package httpapi

// M1-4 接线：agentloop 真循环 + LLM 双适配器（真实/mock）+ ToolCaller 适配（toolinvoker + MCP）。
// handleAIAgent 改为调 Loop.Run；MaxIters 真正生效；mock 路径确定性序列。
import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"linksec/goserver/internal/agentloop"
	"linksec/goserver/internal/mcpclient"
	"linksec/goserver/internal/toolinvoker"
)

// summarizeRaw 证据摘要（截断至 n 字节）。
func summarizeRaw(raw []byte, n int) string {
	if len(raw) <= n {
		return string(raw)
	}
	return string(raw[:n]) + "…"
}

// ── LLM 真实适配器（openai_compatible；补 tools 字段 + ToolCalls 解析）───

type agentLLMAdapter struct{ s *Server }

// ChatTools 实现 agentloop.LLM：真实供应商带工具调用；无配置返回错误（循环走 mock 适配器）。
func (a *agentLLMAdapter) ChatTools(ctx context.Context, msgs []agentloop.Message, tools []map[string]any) (agentloop.Reply, agentloop.Usage, error) {
	cfg := a.s.llm()
	if cfg == nil || cfg.APIKey == "" || cfg.BaseURL == "" {
		return agentloop.Reply{}, agentloop.Usage{}, fmt.Errorf("LLM 未配置")
	}
	return llmChatTools(cfg, "", msgs, tools, 1024)
}

// ── ToolCaller 适配（内部 toolinvoker + 外部 MCP 统一入口）───

type agentToolCaller struct{ s *Server }

// Call 内部工具走 toolinvoker；mcp__* 走 MCP 客户端（含确定性门控）；未知返回错误。
func (c *agentToolCaller) Call(ctx context.Context, name string, args []byte) (string, error) {
	if c.s.invoker.Has(name) {
		res, err := c.s.invoker.Call(ctx, name, args)
		if err != nil {
			return "", err
		}
		if res.IsError && res.Content == "" {
			return "", fmt.Errorf("工具执行失败")
		}
		return res.Content, nil
	}
	if rest, ok := strings.CutPrefix(name, "mcp__"); ok {
		if i := strings.Index(rest, "__"); i > 0 && c.s.mcp.ServerExists(rest[:i]) {
			res, meta, err := c.s.mcp.Call(ctx, rest[:i], rest[i+2:], json.RawMessage(args), "")
			if err != nil && !meta.Gated {
				return "", err
			}
			return res.Content, nil
		}
	}
	return "", fmt.Errorf("工具 %s 未注册", name)
}

// ── 内部工具注册（toolinvoker：唯一 schema 来源）───

func (s *Server) registerAgentTools() {
	s.invoker = toolinvoker.New(32 * 1024)
	s.invoker.WithEvidence(func(name string, args json.RawMessage, res toolinvoker.Result) {
		s.appendToolEvidence(mcpclient.Meta{
			Server: "internal", Tool: name,
			ArgsSummary:   summarizeRaw(args, 200),
			ResultSummary: summarizeRaw([]byte(res.Content), 200),
			ElapsedMs:     res.Elapsed,
			Gated:         false,
		})
	})

	s.invoker.Register(toolinvoker.Tool{
		Name: "nmap_scan", Description: "对目标执行扫描（真实调用平台扫描引擎），返回主机与漏洞摘要",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{
			"target":  map[string]any{"type": "string", "description": "目标 IP / CIDR / 域名"},
			"profile": map[string]any{"type": "string", "enum": []string{"quick_recon", "full_pentest", "stealth", "web_app_audit"}, "description": "扫描配置，默认 quick_recon"},
		}, "required": []string{"target"}},
		Fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var d map[string]any
			_ = json.Unmarshal(args, &d)
			target := orStr(d["target"], "")
			if target == "" {
				return "扫描目标不能为空", nil
			}
			profile := orStr(d["profile"], "quick_recon")
			sid := s.engine.CreateScan(target, profile)
			s.engine.RunScan(sid)
			sc := s.engine.GetScan(sid)
			if sc == nil {
				return "扫描记录缺失", nil
			}
			s.Audit("agent_tool_nmap_scan", "agent 调用 nmap_scan："+target)
			return fmt.Sprintf("扫描 %s 完成：%s，主机 %d 台，漏洞 %d 个，风险评分 %.1f/10",
				sid, sc.ProfileName, len(sc.Hosts), len(sc.VulnIDs), sc.RiskScore), nil
		},
	})
	s.invoker.Register(toolinvoker.Tool{
		Name: "list_assets", Description: "列出平台资产台账（域名/IP/端口/服务，含扫描覆盖与漏洞关联数）",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{}},
		Fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			items := []string{}
			for i, raw := range s.assets.list() {
				if i >= 10 {
					break
				}
				var a map[string]any
				if jsonUnmarshal([]byte(raw), &a) != nil {
					continue
				}
				items = append(items, fmt.Sprintf("%v:%v（覆盖%v次/漏洞%v个）",
					a["type"], a["value"], a["scan_count"], len(anySlice(a["vuln_ids"]))))
			}
			if len(items) == 0 {
				return "资产台账：空", nil
			}
			return "资产台账：" + strings.Join(items, ", "), nil
		},
	})
	s.invoker.Register(toolinvoker.Tool{
		Name: "get_scan", Description: "读取指定扫描任务的详情（阶段状态、主机、漏洞、风险评分）",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{
			"scan_id": map[string]any{"type": "string", "description": "扫描任务 ID"}},
			"required": []string{"scan_id"}},
		Fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var d map[string]any
			_ = json.Unmarshal(args, &d)
			sc := s.engine.GetScan(orStr(d["scan_id"], ""))
			if sc == nil {
				return "扫描不存在", nil
			}
			return fmt.Sprintf("目标 %s，状态 %s，主机 %d 台，漏洞 %d 个，风险 %.1f/10",
				sc.Target, sc.Status, len(sc.Hosts), len(sc.VulnIDs), sc.RiskScore), nil
		},
	})
	s.invoker.Register(toolinvoker.Tool{
		Name: "create_report", Description: "为指定扫描任务生成渗透测试报告",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{
			"scan_id": map[string]any{"type": "string"}}, "required": []string{"scan_id"}},
		Fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var d map[string]any
			_ = json.Unmarshal(args, &d)
			md, ok := s.genReport(orStr(d["scan_id"], ""))
			if !ok {
				return "扫描不存在", nil
			}
			return truncStr(md, 1000), nil
		},
	})

	// 边渗透边记录三工具（复用 agentFactTools 闭包；项目绑定修复在 M2-5）
	s.invoker.Register(toolinvoker.Tool{
		Name: "upsert_project_fact", Description: "把一条已确认的认知写入项目事实黑板（同 fact_key 覆盖更新）",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{
			"fact_key": map[string]any{"type": "string"},
			"category": map[string]any{"type": "string", "enum": []string{"target", "auth", "infra", "business", "finding", "chain", "exploit", "poc", "note"}},
			"summary":  map[string]any{"type": "string"},
			"body":     map[string]any{"type": "string"}},
			"required": []string{"fact_key", "category", "summary", "body"}},
		Fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			u, _, _ := s.agentFactTools(s.firstProjectMap())
			var d map[string]any
			_ = json.Unmarshal(args, &d)
			return u(d), nil
		},
	})
	s.invoker.Register(toolinvoker.Tool{
		Name: "record_vulnerability", Description: "记录一条已复现验证的漏洞（含 POC/影响/修复建议）",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{
			"name": map[string]any{"type": "string"},
			"severity": map[string]any{"type": "string",
				"enum": []string{"critical", "high", "medium", "low", "info"}},
			"target": map[string]any{"type": "string"},
			"poc":    map[string]any{"type": "string"},
			"impact": map[string]any{"type": "string"},
			"remediation": map[string]any{"type": "string"}},
			"required": []string{"name", "severity", "target", "poc", "impact", "remediation"}},
		Fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			_, r, _ := s.agentFactTools(s.firstProjectMap())
			var d map[string]any
			_ = json.Unmarshal(args, &d)
			return r(d), nil
		},
	})
	s.invoker.Register(toolinvoker.Tool{
		Name: "get_facts", Description: "读取项目事实黑板（跨会话沉淀的认知）",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{
			"category": map[string]any{"type": "string"}}},
		Fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			_, _, g := s.agentFactTools(s.firstProjectMap())
			var d map[string]any
			_ = json.Unmarshal(args, &d)
			return g(d), nil
		},
	})
}

// firstProjectMap M2-5：取最近更新项目（updated_at 最新优先；事实写入不再死绑第一个项目）。
func (s *Server) firstProjectMap() map[string]any {
	var best map[string]any
	bestTs := ""
	for _, raw := range s.projects.list() {
		var p map[string]any
		if jsonUnmarshal([]byte(raw), &p) != nil || fmt.Sprint(p["id"]) == "" {
			continue
		}
		ts := orStr(p["updated_at"], orStr(p["created_at"], ""))
		if ts >= bestTs {
			best, bestTs = p, ts
		}
	}
	if best == nil {
		return map[string]any{}
	}
	return best
}

// ── handleAIAgent 重写（M1-4 任务 4.5）：真循环 + MaxIters 生效 + mock 确定性降级 ──

func (s *Server) handleAIAgent(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Goal     string `json:"goal"`
		MaxIters int    `json:"max_iters"`
	}
	_ = readJSON(r, &d)
	if d.Goal == "" {
		writeJSON(w, 400, map[string]any{"error": "目标不能为空"})
		return
	}
	// 目标完整性校验（对齐 Python：缺少 IP/CIDR/域名/URL 拒绝执行）
	if !agentGoalValid(d.Goal) {
		writeJSON(w, 400, map[string]any{"error": "目标完整性校验失败：任务缺少可执行目标（IP/CIDR/域名/URL），已停止执行"})
		return
	}
	maxIters := d.MaxIters
	if maxIters <= 0 {
		maxIters = 20
	}
	if maxIters > 40 {
		maxIters = 40
	}

	// LLM 双适配器：真实（已配置）→ agentLLMAdapter；否则 mock 确定性序列
	var llm agentloop.LLM
	if cfg := s.llm(); cfg != nil && cfg.APIKey != "" && cfg.BaseURL != "" {
		llm = &agentLLMAdapter{s}
	} else {
		llm = agentloop.NewMockLLM()
	}

	// 工具 schema：内部工具（toolinvoker 唯一来源）+ 外部 MCP 工具
	schemas := s.invoker.Catalog()
	for _, t := range s.mcp.Tools() {
		schemas = append(schemas, map[string]any{
			"name":        externalToolName(t.Server, t.Name),
			"description": fmt.Sprintf("[外部 MCP 工具 · %s] %s", t.Server, t.Description),
			"parameters":  t.Parameters,
		})
	}

	loop := agentloop.New(llm, &agentToolCaller{s})
	res, usage, err := loop.Run(r.Context(), d.Goal, schemas, maxIters)
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}

	calls := []map[string]any{}
	for _, c := range res.ToolCalls {
		call := map[string]any{"tool": c.Tool, "params": json.RawMessage(c.Params), "result": c.Result}
		if c.Error {
			call["is_error"] = true
		}
		calls = append(calls, call)
	}
	// M3-1 诚实计量：mock 路径 estimated=true 且 model=mock；真实路径按实际用量
	usageRec := map[string]any{
		"prompt_tokens": usage.In, "completion_tokens": usage.Out,
		"total_tokens": usage.In + usage.Out,
		"estimated":     usage.Estimated,
	}
	model := usage.Model
	if model == "" {
		model = "mock"
	}
	if usage.In+usage.Out > 0 {
		s.recordToken("conversation", "agent-"+genID(), truncStr(d.Goal, 40), model,
			usage.In, usage.Out, "Agent 工具调用循环（v4.5.0 agentloop）")
	}
	s.Audit("ai_agent", "Agent 工具循环："+truncStr(d.Goal, 60)+"（"+fmt.Sprint(len(calls))+" 次工具调用）")
	s.Persist()
	writeJSON(w, 200, map[string]any{
		"success": true, "iterations": res.Iterations, "tool_calls": calls,
		"analysis": res.Analysis, "model": model, "usage": usageRec,
	})
}
