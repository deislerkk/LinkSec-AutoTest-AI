package httpapi

// v4.3.0（M2）：外部 MCP 工具接入 agent 工具体系。
// GET /api/tools —— 内部工具 + 已启用 MCP 工具（OpenAI function schema 合并）
// POST /api/tools/call —— 统一执行入口（内部转发外部 MCP；含证据记录与攻击链证据节点）
import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"linksec/goserver/internal/mcpclient"
)

// internalToolSchemas agent 内部工具白名单（OpenAI function schema，
// 与 Python ai_analyst.AGENT_TOOLS_SCHEMA 对齐，保持硬编码白名单语义）。
func internalToolSchemas() []map[string]any {
	obj := func(props map[string]any, required []string) map[string]any {
		schema := map[string]any{"type": "object", "properties": props}
		if len(required) > 0 {
			schema["required"] = required
		}
		return schema
	}
	return []map[string]any{
		{"name": "nmap_scan", "description": "对目标执行扫描（真实调用平台扫描引擎），返回主机与漏洞摘要",
			"parameters": obj(map[string]any{
				"target": map[string]any{"type": "string", "description": "目标 IP / CIDR / 域名"},
				"profile": map[string]any{"type": "string",
					"enum": []string{"quick_recon", "full_pentest", "stealth", "web_app_audit"},
					"description": "扫描配置，默认 quick_recon"}}, []string{"target"})},
		{"name": "list_assets", "description": "列出平台资产台账（域名/IP/端口/服务，含扫描覆盖与漏洞关联数）",
			"parameters": obj(map[string]any{}, nil)},
		{"name": "get_scan", "description": "读取指定扫描任务的详情（阶段状态、主机、漏洞、风险评分）",
			"parameters": obj(map[string]any{"scan_id": map[string]any{"type": "string", "description": "扫描任务 ID"}}, []string{"scan_id"})},
		{"name": "create_report", "description": "为指定扫描任务生成渗透测试报告",
			"parameters": obj(map[string]any{"scan_id": map[string]any{"type": "string"}}, []string{"scan_id"})},
		{"name": "upsert_project_fact", "description": "把一条已确认的认知写入项目事实黑板（同 fact_key 覆盖更新）",
			"parameters": obj(map[string]any{
				"fact_key": map[string]any{"type": "string"},
				"category": map[string]any{"type": "string", "enum": []string{"target", "auth", "infra", "business", "finding", "chain", "poc"}},
				"summary":  map[string]any{"type": "string"},
				"body":     map[string]any{"type": "string"}}, []string{"fact_key", "category", "summary", "body"})},
		{"name": "record_vulnerability", "description": "记录一条已复现验证的漏洞（含 POC/影响/修复建议）",
			"parameters": obj(map[string]any{
				"name":        map[string]any{"type": "string"},
				"severity":    map[string]any{"type": "string", "enum": []string{"critical", "high", "medium", "low", "info"}},
				"target":      map[string]any{"type": "string"},
				"poc":         map[string]any{"type": "string"},
				"impact":      map[string]any{"type": "string"},
				"remediation": map[string]any{"type": "string"}}, []string{"name", "severity", "target", "poc", "impact", "remediation"})},
		{"name": "get_facts", "description": "读取项目事实黑板（跨会话沉淀的认知）",
			"parameters": obj(map[string]any{"category": map[string]any{"type": "string"}}, nil)},
	}
}

// externalToolName 外部工具函数名（防与内部工具重名）。
func externalToolName(server, tool string) string {
	return "mcp__" + server + "__" + tool
}

// resolveExternalTool 按函数名解析 server/tool（以 Manager.Tools 注册表为准，避免名字解析歧义）。
// v4.3.0（M3）：注册表未命中但 server 在配置中声明（enabled=false 或未放行）时仍解析成功，
// 由 Manager.Call 内的确定性门控拒绝并返回门控原因（防御 LLM 幻觉调用未放行工具）。
func (s *Server) resolveExternalTool(name string) (server, tool string, ok bool) {
	for _, t := range s.mcp.Tools() {
		if externalToolName(t.Server, t.Name) == name {
			return t.Server, t.Name, true
		}
	}
	if rest, found := strings.CutPrefix(name, "mcp__"); found {
		if i := strings.Index(rest, "__"); i > 0 && s.mcp.ServerExists(rest[:i]) {
			return rest[:i], rest[i+2:], true
		}
	}
	return "", "", false
}

// handleListAgentTools GET /api/tools：内部 + 外部工具合并清单。
// M1-2：内部工具清单以 toolinvoker.Catalog() 为唯一来源（删除第二份硬编码定义）。
func (s *Server) handleListAgentTools(w http.ResponseWriter, r *http.Request) {
	internal := s.invoker.Catalog()
	external := []map[string]any{} // 保证 JSON 序列化为 [] 而非 null（无 MCP 配置时外部工具为空）
	for _, t := range s.mcp.Tools() {
		params := t.Parameters
		if params == nil {
			params = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		external = append(external, map[string]any{
			"name":        externalToolName(t.Server, t.Name),
			"description": fmt.Sprintf("[外部 MCP 工具 · %s] %s", t.Server, t.Description),
			"parameters":  params,
			"source":      "mcp",
			"server":      t.Server,
			"tool":        t.Name,
		})
	}
	writeJSON(w, 200, map[string]any{
		"internal": internal, "external": external,
		"total": len(internal) + len(external),
	})
}

// handleToolsCall POST /api/tools/call：统一执行入口（转发外部 MCP 工具并记录证据）。
func (s *Server) handleToolsCall(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Name           string          `json:"name"`
		Args           json.RawMessage `json:"args"`
		ConversationID string          `json:"conversation_id"`
	}
	if err := readJSON(r, &d); err != nil {
		writeJSON(w, 400, map[string]any{"error": "参数错误"})
		return
	}
	// M1-2（F-TOOL-1）：内部工具经 toolinvoker 统一执行（此前一律 400）
	if s.invoker.Has(d.Name) {
		res, err := s.invoker.Call(r.Context(), d.Name, d.Args)
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		s.Audit("tool_call_internal", "内部工具调用 "+d.Name)
		s.Persist()
		writeJSON(w, 200, map[string]any{
			"content": res.Content, "is_error": res.IsError,
			"meta": map[string]any{
				"server": "internal", "tool": d.Name,
				"args_summary":   summarizeRaw(d.Args, 200),
				"result_summary": summarizeRaw([]byte(res.Content), 200),
				"elapsed_ms":     res.Elapsed, "gated": false,
			},
		})
		return
	}
	server, tool, ok := s.resolveExternalTool(d.Name)
	if !ok {
		// 非内部也非外部：拒绝
		writeJSON(w, 400, map[string]any{"error": "未知的工具：" + d.Name})
		return
	}
	start := time.Now()
	res, meta, err := s.mcp.Call(r.Context(), server, tool, d.Args, d.ConversationID)
	if err != nil && !meta.Gated {
		writeJSON(w, 502, map[string]any{"error": err.Error(), "meta": meta})
		return
	}
	if meta.ElapsedMs == 0 {
		meta.ElapsedMs = time.Since(start).Milliseconds()
	}
	// 证据：审计 + 攻击链证据节点（含被门控拒绝的调用）
	s.Audit("mcp_tool_call", fmt.Sprintf("MCP %s/%s：%s", server, tool,
		map[bool]string{true: "门控拒绝", false: "已执行"}[meta.Gated]))
	s.appendToolEvidence(meta)
	s.Persist()
	writeJSON(w, 200, map[string]any{
		"content": res.Content, "is_error": res.IsError,
		"truncated": res.Truncated, "overflow_path": res.OverflowPath,
		"meta": meta,
	})
}

// appendToolEvidence 追加攻击链证据节点（专用证据链 agent-tools-evidence）。
func (s *Server) appendToolEvidence(meta mcpclient.Meta) {
	const cid = "agent-tools-evidence"
	var chain map[string]any
	if !s.chains.get(cid, &chain) {
		chain = map[string]any{
			"id": cid, "name": "Agent 外部工具证据链", "status": "verified",
			"risk_level": "low", "auto": true, "steps": []any{},
			"graph": map[string]any{"nodes": []any{}, "edges": []any{}},
			"created_at": nowISO(),
		}
	}
	g, _ := chain["graph"].(map[string]any)
	if g == nil {
		g = map[string]any{"nodes": []any{}, "edges": []any{}}
		chain["graph"] = g
	}
	nodes := anySlice(g["nodes"])
	edges := anySlice(g["edges"])
	prev := ""
	if len(nodes) > 0 {
		if last, ok := nodes[len(nodes)-1].(map[string]any); ok {
			prev = fmt.Sprint(last["id"])
		}
	}
	nid := fmt.Sprintf("ev-%d", time.Now().UnixNano())
	label := fmt.Sprintf("MCP %s/%s", meta.Server, meta.Tool)
	if meta.Gated {
		label += "（被门控拒绝）"
	}
	nodes = append(nodes, map[string]any{
		"id": nid, "kind": "evidence", "label": label,
		"server": meta.Server, "tool": meta.Tool,
		"args_summary": meta.ArgsSummary, "result_summary": meta.ResultSummary,
		"elapsed_ms": meta.ElapsedMs, "gated": meta.Gated,
		"gate_reason": meta.GateReason, "ts": nowISO(),
	})
	if prev != "" {
		edges = append(edges, map[string]any{"from": prev, "to": nid, "kind": "spawns"})
	}
	g["nodes"], g["edges"] = nodes, edges
	steps := anySlice(chain["steps"])
	steps = append(steps, map[string]any{
		"action": label, "target": meta.Server + "/" + meta.Tool,
		"result": meta.ResultSummary, "timestamp": nowISO(),
	})
	chain["steps"] = steps
	chain["updated_at"] = nowISO()
	s.chains.put(cid, chain)
}

var _ = strings.TrimSpace
