package httpapi

// 工具目录装配：内部工具在这里注册契约（领域实现见 toolimpl.go），外部
// MCP 工具经 tools.Provider 接缝进入同一目录。这是工具 schema 的唯一来源；
// 调用器的资源策略（预算/超时/截断/证据）由 tools.Invoker 统一施加。
import (
	"context"
	"time"

	"linksec/goserver/internal/tools"
)

var scanBinaries = []string{"nmap", "masscan", "nikto", "hydra", "enum4linux",
	"whatweb", "gobuster", "nuclei", "subfinder", "ffuf", "sqlmap", "curl"}

// setupToolCatalog 装配目录、调用器与证据落库接缝。
func (s *Server) setupToolCatalog() {
	s.toolCatalog = tools.NewCatalog(s.mcp) // mcpclient.Manager 实现 tools.Provider
	s.registerInternalTools()

	// 预算与超限落盘目录来自 mcp.json（内部 + 外部共用）；单次超时用
	// tools.DefaultTimeout，外部 MCP 传输另有自己的 call_timeout_seconds。
	policy := tools.Policy{}
	if s.mcp != nil && s.mcp.Config() != nil {
		cfg := s.mcp.Config()
		policy.Budget = cfg.MaxCallsPerSession
		policy.OverflowDir = cfg.ResultDir
	}
	s.toolInvoker = tools.NewInvoker(s.toolCatalog, policy, toolRecorder{s: s})
}

// registerInternalTools 注册 7 个内部工具的 schema 与领域实现。
// schema 与实现同居，新增工具只需在这里注册一次。
func (s *Server) registerInternalTools() {
	obj := func(props map[string]any, required ...string) map[string]any {
		schema := map[string]any{"type": "object", "properties": props}
		if len(required) > 0 {
			schema["required"] = required
		}
		return schema
	}

	s.toolCatalog.Register(tools.Tool{
		Name: "nmap_scan", Description: "对目标执行扫描（真实调用平台扫描引擎），返回主机与漏洞摘要",
		Binaries: scanBinaries,
		// 一次扫描可能持续很久，给工具一个宽松上限；普通工具用调用器默认值。
		Timeout: 30 * time.Minute,
		Parameters: obj(map[string]any{
			"target": map[string]any{"type": "string", "description": "目标 IP / CIDR / 域名"},
			"profile": map[string]any{"type": "string",
				"enum":        []string{"quick_recon", "full_pentest", "stealth", "web_app_audit"},
				"description": "扫描配置，默认 quick_recon"}}, "target"),
		Run: s.toolNmapScan,
	})
	s.toolCatalog.Register(tools.Tool{
		Name: "list_assets", Description: "列出平台资产台账（域名/IP/端口/服务，含扫描覆盖与漏洞关联数）",
		Parameters: obj(map[string]any{}),
		Run:        s.toolListAssets,
	})
	s.toolCatalog.Register(tools.Tool{
		Name: "get_scan", Description: "读取指定扫描任务的详情（阶段状态、主机、漏洞、风险评分）",
		Parameters: obj(map[string]any{"scan_id": map[string]any{"type": "string", "description": "扫描任务 ID"}}, "scan_id"),
		Run:        s.toolGetScan,
	})
	s.toolCatalog.Register(tools.Tool{
		Name: "create_report", Description: "为指定扫描任务生成渗透测试报告（scan_id 可为 latest）",
		Parameters: obj(map[string]any{"scan_id": map[string]any{"type": "string"}}, "scan_id"),
		Run:        s.toolCreateReport,
	})
	s.toolCatalog.Register(tools.Tool{
		Name: "upsert_project_fact", Description: "把一条已确认的认知写入项目事实黑板（同 fact_key 覆盖更新）",
		Parameters: obj(map[string]any{
			"fact_key": map[string]any{"type": "string"},
			"category": map[string]any{"type": "string", "enum": []string{"target", "auth", "infra", "business", "finding", "chain", "poc"}},
			"summary":  map[string]any{"type": "string"},
			"body":     map[string]any{"type": "string"}}, "fact_key", "category", "summary", "body"),
		Run: s.toolUpsertProjectFact,
	})
	s.toolCatalog.Register(tools.Tool{
		Name: "record_vulnerability", Description: "记录一条已复现验证的漏洞（含 POC/影响/修复建议）",
		Parameters: obj(map[string]any{
			"name":        map[string]any{"type": "string"},
			"severity":    map[string]any{"type": "string", "enum": []string{"critical", "high", "medium", "low", "info"}},
			"target":      map[string]any{"type": "string"},
			"poc":         map[string]any{"type": "string"},
			"impact":      map[string]any{"type": "string"},
			"remediation": map[string]any{"type": "string"}}, "name", "severity", "target", "poc", "impact", "remediation"),
		Run: s.toolRecordVulnerability,
	})
	s.toolCatalog.Register(tools.Tool{
		Name: "get_facts", Description: "读取项目事实黑板（跨会话沉淀的认知）",
		Parameters: obj(map[string]any{"category": map[string]any{"type": "string"}}),
		Run:        s.toolGetFacts,
	})
}

// invokeTool 经唯一调用入口执行一次工具调用，返回结果与 agent tool_calls 项。
func (s *Server) invokeTool(ctx context.Context, actor, conv string, allowed []string, name string, args map[string]any) (tools.Result, map[string]any) {
	res, _ := s.toolInvoker.Call(ctx, tools.Request{
		Name: name, Args: mustRaw(args), Actor: actor, ConversationID: conv, Allowed: allowed,
	})
	return res, toolCallRecord(res, args)
}

// toolCallRecord 把调用结果转成 agent 结果里的 tool_calls 项。
// 字段与 Python 版外部工具调用记录兼容（server/tool_name/gated/gate_reason…）。
func toolCallRecord(res tools.Result, params map[string]any) map[string]any {
	rec := map[string]any{
		"tool": res.Meta.Name, "params": params,
		"result":       truncStr(res.Content, 300),
		"source":       res.Meta.Source,
		"server":       res.Meta.Server,
		"tool_name":    res.Meta.Tool,
		"args_summary": res.Meta.ArgsSummary, "result_summary": res.Meta.ResultSummary,
		"elapsed_ms": res.Meta.ElapsedMs, "gated": res.Meta.Gated,
		"gate_reason": res.Meta.GateReason,
	}
	if res.IsError {
		rec["is_error"] = true
	}
	if res.Truncated {
		rec["truncated"] = true
	}
	return rec
}
