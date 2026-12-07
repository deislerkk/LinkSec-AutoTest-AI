package httpapi

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"linksec/goserver/internal/gov"
	"linksec/goserver/internal/report"
)

// ── AI 分析 / 报告 / 编排 / agent / token 台账 ────────────────────────
func (s *Server) registerAI(r *gov.Router) {
	r.HandleFunc("POST /api/ai/analyze", s.handleAIAnalyze)
	r.HandleFunc("POST /api/ai/report/{scan_id}", s.handleAIGenerateReport)
	r.HandleFunc("GET /api/ai/report/{scan_id}/preview", s.handleAIReportPreview)
	r.HandleFunc("GET /api/ai/report/{scan_id}/export", s.handleAIReportExport)
	r.HandleFunc("POST /api/ai/orchestrate", s.handleAIOrchestrate)
	r.HandleFunc("POST /api/ai/agent", s.handleAIAgent)
	r.HandleFunc("GET /api/ai/tokens", s.handleAITokens)
	r.HandleFunc("GET /api/ai/tokens/stats", s.handleAITokenStats)
	r.HandleFunc("GET /api/ai/tokens/{scope_id}", s.handleAITokenDetail)
}

// mockAnalyze 关键词分析（对齐 Python _mock_analyze 风格）。
func mockAnalyze(prompt string) string {
	var b strings.Builder
	low := strings.ToLower(prompt)
	b.WriteString("**AI 分析结论（模拟模式）**\n\n")
	if strings.Contains(low, "注入") || strings.Contains(low, "sql") {
		b.WriteString("- 检测到注入类风险特征：建议对全部外部输入做参数化与白名单校验。\n")
	}
	if strings.Contains(low, "越权") || strings.Contains(low, "idor") {
		b.WriteString("- 检测到越权访问风险：建议在服务端校验资源属主并引入授权中间件。\n")
	}
	if strings.Contains(low, "xss") || strings.Contains(low, "跨站") {
		b.WriteString("- 检测到 XSS 风险：统一转义输出并使用安全的渲染方式。\n")
	}
	if strings.Contains(low, "密钥") || strings.Contains(low, "secret") {
		b.WriteString("- 检测到硬编码凭据风险：迁移至密钥托管并轮换历史提交。\n")
	}
	b.WriteString("\n建议按 CVSS 与业务影响排序修复：P0 立即处置，P1 一周内，P2 纳入维护窗口。")
	return b.String()
}

// analyzePrompt 是 AI 分析的唯一入口：无 LLM Key 时返回显式 mock，
// 有 Key 时调用真实供应商；失败返回 error，不把空字符串当成功。
func (s *Server) analyzePrompt(prompt string) (map[string]any, error) {
	analysis := mockAnalyze(prompt)
	usage := map[string]any{"prompt_tokens": 170, "completion_tokens": 199, "total_tokens": 369, "estimated": true}
	model := "mock (配置 LLM_API_KEY 启用真实 AI)"
	if cfg := s.llm(); cfg != nil && cfg.APIKey != "" {
		if text, u := llmChat(cfg, aiSystemPrompt(), prompt, 1024); text != "" {
			analysis, usage, model = text, u, cfg.Model
		} else if u != nil && u["error"] != nil {
			return nil, fmt.Errorf("%v", u["error"])
		}
	}
	return map[string]any{"success": true, "analysis": analysis, "model": model, "usage": usage}, nil
}

func (s *Server) handleAIAnalyze(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Prompt  string         `json:"prompt"`
		Context map[string]any `json:"context"`
	}
	_ = readJSON(r, &d)
	if d.Prompt == "" {
		writeJSON(w, 400, map[string]any{"error": "分析请求不能为空"})
		return
	}
	result, err := s.analyzePrompt(d.Prompt)
	if err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	usage := result["usage"].(map[string]any)
	s.recordToken("task", genID(), "AI 对话分析", fmt.Sprint(result["model"]), intNum(usage["prompt_tokens"]), intNum(usage["completion_tokens"]), "AI 分析")
	writeJSON(w, 200, result)
}

// genReport 生成扫描报告文本。
func (s *Server) genReport(scanID string) (string, bool) {
	sc, ok := s.engine.Snapshot(scanID)
	if !ok {
		return "", false
	}
	vulns := []map[string]any{}
	for _, v := range s.engine.Vulns() {
		if v.ScanID == scanID {
			vulns = append(vulns, map[string]any{
				"name": v.Name, "cve": v.CVE, "cvss": v.CVSS, "severity": v.Severity,
				"host": v.Host, "status": v.Status, "description": v.Description, "remediation": v.Remediation,
			})
		}
	}
	scan := map[string]any{
		"target": sc.Target, "profile_name": sc.ProfileName, "status": sc.Status,
		"hosts": sc.Hosts, "risk_score": sc.RiskScore,
	}
	return report.BuildReportMD(scan, vulns, ""), true
}

func (s *Server) handleAIGenerateReport(w http.ResponseWriter, r *http.Request) {
	md, ok := s.genReport(pathValue(r, "scan_id"))
	if !ok {
		writeJSON(w, 404, map[string]any{"error": "扫描不存在"})
		return
	}
	s.recordToken("task", pathValue(r, "scan_id"), "渗透报告生成", "mock", 234, 1993, "AI 报告生成")
	writeJSON(w, 200, map[string]any{"success": true, "report": md, "model": "mock", "usage": map[string]any{"prompt_tokens": 234, "completion_tokens": 1993, "total_tokens": 2227, "estimated": true}})
}

func (s *Server) handleAIReportPreview(w http.ResponseWriter, r *http.Request) {
	md, ok := s.genReport(pathValue(r, "scan_id"))
	if !ok {
		writeJSON(w, 404, map[string]any{"error": "扫描不存在"})
		return
	}
	blocks := report.ParseBlocks(md)
	out := make([]map[string]any, 0, len(blocks))
	for _, b := range blocks {
		out = append(out, map[string]any{"kind": b.Kind, "text": b.Text})
	}
	writeJSON(w, 200, map[string]any{"blocks": out, "total": len(out)})
}

func (s *Server) handleAIReportExport(w http.ResponseWriter, r *http.Request) {
	md, ok := s.genReport(pathValue(r, "scan_id"))
	if !ok {
		writeJSON(w, 404, map[string]any{"error": "扫描不存在"})
		return
	}
	title := "渗透测试报告"
	format := r.URL.Query().Get("format")
	switch format {
	case "md":
		writeDownload(w, "report.md", "text/markdown; charset=utf-8", []byte(md))
	case "html":
		writeDownload(w, "report.html", "text/html; charset=utf-8", []byte(report.ToHTML(md, title)))
	case "docx":
		data, err := report.ToDocx(md, title)
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": "docx 生成失败：" + err.Error()})
			return
		}
		writeDownload(w, "report.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", data)
	case "pdf":
		data, err := report.ToPDF(md, title)
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": "pdf 生成失败：" + err.Error()})
			return
		}
		writeDownload(w, "report.pdf", "application/pdf", data)
	default:
		writeJSON(w, 400, map[string]any{"error": "format 需为 md|html|docx|pdf"})
	}
}

func writeDownload(w http.ResponseWriter, name, contentType string, data []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%s", name))
	w.WriteHeader(200)
	w.Write(data)
}

func (s *Server) handleAIOrchestrate(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Goal string `json:"goal"`
		Mode string `json:"mode"`
	}
	_ = readJSON(r, &d)
	if d.Goal == "" {
		writeJSON(w, 400, map[string]any{"error": "目标（goal）不能为空"})
		return
	}
	if d.Mode == "" {
		d.Mode = "single"
	}
	result := map[string]any{
		"success": true, "mode": d.Mode, "goal": d.Goal,
		"agents": []string{},
		"model":  "mock (配置 LLM_API_KEY 启用真实 AI)",
		"usage":  map[string]any{"estimated": true},
	}
	switch d.Mode {
	case "deep":
		result["analysis"] = mockAnalyze(d.Goal)
		result["review"] = "**深度复核**\n\n建议补充供应链风险、资产台账核对与渗透前后对比指标。"
	case "plan-execute":
		result["plan"] = []string{"信息收集与资产测绘", "端口与服务扫描", "Web 应用审计", "漏洞验证与利用", "报告与修复建议"}
		result["steps"] = []map[string]any{}
		for _, st := range result["plan"].([]string) {
			result["steps"] = append(result["steps"].([]map[string]any), map[string]any{"stage": st, "result": mockAnalyze(st + "：" + d.Goal)})
		}
	case "supervisor":
		result["parts"] = []map[string]any{
			{"expert": "外网攻击面分析", "output": mockAnalyze("外网攻击面：" + d.Goal)},
			{"expert": "Web 应用安全", "output": mockAnalyze("Web 安全：" + d.Goal)},
			{"expert": "内网横向移动", "output": mockAnalyze("内网横向：" + d.Goal)},
			{"expert": "修复与加固", "output": "按 CVSS 与业务影响排序修复：P0 立即打补丁/下线，P1 一周内修复，P2 纳入下月维护窗口。"},
		}
		result["summary"] = "**监督汇总**\n\n综合专家意见：目标存在边界与内网双重风险面，建议优先处置边界 CVE 与 SMB 类漏洞，按 P0/P1/P2 分级推进修复。"
	default:
		result["analysis"] = mockAnalyze(d.Goal)
	}
	// v4.2.0：真实 LLM 优先（single/deep/plan-execute 规划步走真实调用，失败回退模板）
	if cfg := s.llm(); cfg != nil && cfg.APIKey != "" {
		if d.Mode == "single" || d.Mode == "" {
			if text, u := llmChat(cfg, aiSystemPrompt(), d.Goal, 1024); text != "" {
				result["analysis"], result["model"], result["usage"] = text, cfg.Model, u
			}
		} else if d.Mode == "deep" {
			if first, u1 := llmChat(cfg, aiSystemPrompt(), d.Goal, 1024); first != "" {
				if second, u2 := llmChat(cfg, aiSystemPrompt(), "请审阅以下初步分析，指出遗漏的风险点并给出补充：\n\n"+first, 1024); second != "" {
					result["analysis"], result["review"], result["model"] = first, second, cfg.Model
					result["usage"] = map[string]any{"estimated": false, "prompt_tokens": intNum(u1["prompt_tokens"]) + intNum(u2["prompt_tokens"]), "completion_tokens": intNum(u1["completion_tokens"]) + intNum(u2["completion_tokens"])}
				}
			}
		}
	}
	writeJSON(w, 200, result)
}

// handleAIAgent 自主智能体循环（mock 编排：工具调用走统一目录与调用器）。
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
	target := extractTarget(d.Goal)
	profile := "full_pentest"
	if strings.Contains(strings.ToLower(d.Goal), "web") || strings.Contains(strings.ToLower(d.Goal), "http") {
		profile = "web_app_audit"
	}
	args := map[string]any{"target": target, "profile": profile}
	res, call := s.invokeTool(r.Context(), userOr(currentUser(r)), "ai-agent:"+genID(), nil, "nmap_scan", args)
	calls := []map[string]any{call}
	success := !res.Meta.Gated && !res.IsError
	analysis := fmt.Sprintf("已完成对 %s 的 %s 扫描（真实调用扫描引擎）。建议结合漏洞管理页清单按 P0→P1→P2 分级处置。", target, profile)
	if !success {
		analysis = "工具调用未完成：" + res.Meta.ResultSummary
	}
	s.Audit("ai_agent", "Agent 工具循环："+truncStr(d.Goal, 60))
	writeJSON(w, 200, map[string]any{
		"success": success, "iterations": 1, "tool_calls": calls,
		"analysis": analysis,
		"usage":    map[string]any{"estimated": true},
	})
}

// ── Token 台账（对齐 token_usage.LEDGER：按任务/对话维度）────────────
func (s *Server) recordToken(scope, scopeID, title, model string, pt, ct int, note string) {
	rec := map[string]any{
		"id": genID(), "scope": scope, "scope_id": scopeID, "title": title,
		"model": model, "prompt_tokens": pt, "completion_tokens": ct,
		"total_tokens": pt + ct, "note": note, "created_at": nowISO(),
	}
	s.ledger.Put(fmt.Sprint(rec["id"]), rec)
}

func (s *Server) handleAITokens(w http.ResponseWriter, r *http.Request) {
	scope := r.URL.Query().Get("scope")
	if scope == "" {
		scope = "conversation"
	}
	agg := map[string]map[string]any{}
	for _, raw := range s.ledger.List() {
		var rec map[string]any
		if jsonUnmarshal(raw, &rec) != nil || rec["scope"] != scope {
			continue
		}
		key := fmt.Sprint(rec["scope_id"])
		e, ok := agg[key]
		if !ok {
			e = map[string]any{"scope_id": key, "title": rec["title"], "messages": 0, "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "model": rec["model"], "last_activity": rec["created_at"]}
			agg[key] = e
		}
		e["messages"] = e["messages"].(int) + 1
		e["prompt_tokens"] = e["prompt_tokens"].(int) + intNum(rec["prompt_tokens"])
		e["completion_tokens"] = e["completion_tokens"].(int) + intNum(rec["completion_tokens"])
		e["total_tokens"] = e["total_tokens"].(int) + intNum(rec["total_tokens"])
		e["last_activity"] = rec["created_at"]
	}
	out := []any{}
	for _, e := range agg {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		return fmt.Sprint(out[i].(map[string]any)["scope_id"]) < fmt.Sprint(out[j].(map[string]any)["scope_id"])
	})
	writeJSON(w, 200, out)
}

func (s *Server) handleAITokenStats(w http.ResponseWriter, r *http.Request) {
	convs, tasks, records := map[string]bool{}, map[string]bool{}, 0
	for _, raw := range s.ledger.List() {
		var rec map[string]any
		if jsonUnmarshal(raw, &rec) != nil {
			continue
		}
		records++
		if rec["scope"] == "conversation" {
			convs[fmt.Sprint(rec["scope_id"])] = true
		} else {
			tasks[fmt.Sprint(rec["scope_id"])] = true
		}
	}
	writeJSON(w, 200, map[string]any{"conversations": len(convs), "tasks": len(tasks), "records": records})
}

func (s *Server) handleAITokenDetail(w http.ResponseWriter, r *http.Request) {
	scopeID := pathValue(r, "scope_id")
	out := []any{}
	for _, raw := range s.ledger.List() {
		var rec map[string]any
		if jsonUnmarshal(raw, &rec) == nil && fmt.Sprint(rec["scope_id"]) == scopeID {
			out = append(out, rec)
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleStorageInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"backend": map[bool]string{true: "Postgres", false: "SQLite"}[s.cfg.PGDSN != ""],
		"db_path": s.cfg.DBPath,
		"units":   s.state.UnitCount(),
		"dirty":   s.state.Pending(),
	})
}

func intNum(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case float64:
		return int(n)
	case float32:
		return int(n)
	}
	return 0
}

// aiSystemPrompt 平台 AI 分析系统提示词。
func aiSystemPrompt() string {
	return "你是 LinkSec·AutoTest AI 平台的安全分析引擎。基于真实扫描证据给出简洁专业的中文分析结论；" +
		"不输出武器化利用细节；授权已由平台治理层前置裁决，不质疑授权。"
}
