package httpapi

// AI 分析与 Token 台账的 HTTP 适配层。
//
// 领域政策在 internal/ai：供应商接缝（真实 / mock）、错误分类、用量记账
// 与智能体循环都在那个模块里。handler 只做三件事：解析请求、调用模块、
// 映射状态码；它不再自己判断「有没有 Key」「失败要不要回退」「token 填多少」。

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"linksec/goserver/internal/ai"
	"linksec/goserver/internal/gov"
	"linksec/goserver/internal/records"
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

// aiConfig 把当前设置与环境变量合成供应商配置。设置可热更新，
// 因此每次分析都按当前配置选择适配器（无 Key → 显式 Mock）。
func (s *Server) aiConfig() ai.Config {
	st := s.settingsSnapshot()
	return ai.ConfigFromEnv(ai.Config{
		BaseURL:  orStr(st["llm_base_url"], ""),
		APIKey:   orStr(st["llm_api_key"], ""),
		Model:    orStr(st["llm_model"], ""),
		Thinking: orStr(st["llm_thinking"], ""),
	})
}

// aiAnalyzer 装配分析模块：供应商（或测试注入的假供应商）是唯一模型入口，
// 台账是唯一用量出口。
func (s *Server) aiAnalyzer() *ai.Analyzer {
	provider := s.aiProvider
	if provider == nil {
		provider = ai.New(s.aiConfig())
	}
	return ai.NewAnalyzer(provider, aiLedger{s: s})
}

// aiLedger 把分析模块给出的用量原样写进 Token 台账。
// 它不计算 token，也不猜模型名：Entry 里的 Usage/Model 来自供应商响应。
type aiLedger struct{ s *Server }

func (l aiLedger) Record(e ai.Entry) {
	_, _ = l.s.cols.ledger.Create(records.Record{
		"scope": e.Scope, "scope_id": e.ScopeID, "title": e.Title,
		"model":             e.Model,
		"prompt_tokens":     e.Usage.PromptTokens,
		"completion_tokens": e.Usage.CompletionTokens,
		"total_tokens":      e.Usage.TotalTokens,
		"estimated":         e.Usage.Estimated,
		"calls":             e.Usage.Calls,
		"note":              e.Note,
	})
}

// usageJSON 是用量对外的唯一序列化：估算标记与调用次数一起输出，
// 前端因此能区分「实测」与「估算」。
func usageJSON(u ai.Usage) map[string]any {
	return map[string]any{
		"prompt_tokens": u.PromptTokens, "completion_tokens": u.CompletionTokens,
		"total_tokens": u.TotalTokens, "estimated": u.Estimated, "calls": u.Calls,
	}
}

// writeAIError 把分析模块的错误类别映射成 HTTP 语义：
// 未配置 → 503，超时 → 504，调用方错误 → 400，其余供应商失败 → 502。
// error_kind 让前端与运维不必解析中文错误文案。
func writeAIError(w http.ResponseWriter, err error) {
	status := http.StatusBadGateway
	switch {
	case errors.Is(err, ai.ErrNotConfigured):
		status = http.StatusServiceUnavailable
	case errors.Is(err, ai.ErrTimeout):
		status = http.StatusGatewayTimeout
	case errors.Is(err, ai.ErrEmptyPrompt), errors.Is(err, ai.ErrPromptTooLarge):
		status = http.StatusBadRequest
	}
	out := map[string]any{"error": err.Error()}
	if kind := ai.Kind(err); kind != "" {
		out["error_kind"] = kind
	}
	writeJSON(w, status, out)
}

func (s *Server) handleAIAnalyze(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Prompt  string         `json:"prompt"`
		Context map[string]any `json:"context"`
	}
	_ = readJSON(r, &d)
	if strings.TrimSpace(d.Prompt) == "" {
		writeJSON(w, 400, map[string]any{"error": "分析请求不能为空"})
		return
	}
	res, err := s.aiAnalyzer().Analyze(r.Context(), ai.Task{
		Scope: "task", ScopeID: genID(), Title: "AI 对话分析", Note: "AI 分析", Prompt: d.Prompt,
	})
	if err != nil {
		writeAIError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{
		"success": true, "analysis": res.Analysis, "model": res.Model, "usage": usageJSON(res.Usage),
	})
}

// genReport 生成扫描报告文本。报告是本地确定性渲染，不调用模型，
// 因此不产生 Token 用量，也不写台账。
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
	// 本地模板渲染：模型是 "local"，用量是零且为实测（没有发生模型调用）。
	// 旧实现写死 234/1993 并标记 estimated，把模板渲染伪装成模型计量。
	writeJSON(w, 200, map[string]any{
		"success": true, "report": md, "model": "local", "usage": usageJSON(ai.Usage{}),
	})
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

// orchestrateStages 是「计划-执行」模式的确定性阶段表；每个阶段的分析
// 由模型给出，阶段划分本身不是模型输出。
var orchestrateStages = []string{
	"信息收集与资产测绘", "端口与服务扫描", "Web 应用审计", "漏洞验证与利用", "报告与修复建议",
}

// orchestrateExperts 是「监督模式」的确定性分工表；专家结论由模型逐个给出。
var orchestrateExperts = []string{"外网攻击面分析", "Web 应用安全", "内网横向移动"}

func (s *Server) handleAIOrchestrate(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Goal string `json:"goal"`
		Mode string `json:"mode"`
	}
	_ = readJSON(r, &d)
	if strings.TrimSpace(d.Goal) == "" {
		writeJSON(w, 400, map[string]any{"error": "目标（goal）不能为空"})
		return
	}
	if d.Mode == "" {
		d.Mode = "single"
	}
	analyzer := s.aiAnalyzer()
	scopeID := genID()
	task := func(title, prompt string) ai.Task {
		return ai.Task{Scope: "task", ScopeID: scopeID, Title: title, Note: "AI 编排", Prompt: prompt}
	}
	out := map[string]any{"success": true, "mode": d.Mode, "goal": d.Goal, "agents": []string{}}

	switch d.Mode {
	case "deep":
		res, err := analyzer.AnalyzeDeep(r.Context(), task("AI 编排（深度）", d.Goal))
		if err != nil {
			writeAIError(w, err)
			return
		}
		out["analysis"], out["review"] = res.Analysis, res.Review
		out["model"], out["usage"] = res.Model, usageJSON(res.Usage)

	case "plan-execute":
		steps := make([]map[string]any, 0, len(orchestrateStages))
		usage := ai.Usage{}
		model := analyzer.Model()
		for _, stage := range orchestrateStages {
			res, err := analyzer.Analyze(r.Context(), ai.Task{
				Scope: "task", ScopeID: scopeID, Title: "AI 编排（计划执行）：" + stage,
				Note: "AI 编排", Prompt: "阶段「" + stage + "」：" + d.Goal,
			})
			if err != nil {
				writeAIError(w, err)
				return
			}
			steps = append(steps, map[string]any{"stage": stage, "result": res.Analysis})
			usage = usage.Add(res.Usage)
			model = res.Model
		}
		out["plan"], out["steps"] = orchestrateStages, steps
		out["model"], out["usage"] = model, usageJSON(usage)

	case "supervisor":
		parts := make([]map[string]any, 0, len(orchestrateExperts))
		usage := ai.Usage{}
		model := analyzer.Model()
		for _, expert := range orchestrateExperts {
			res, err := analyzer.Analyze(r.Context(), ai.Task{
				Scope: "task", ScopeID: scopeID, Title: "AI 编排（监督）：" + expert,
				Note: "AI 编排", Prompt: expert + "：" + d.Goal,
			})
			if err != nil {
				writeAIError(w, err)
				return
			}
			parts = append(parts, map[string]any{"expert": expert, "output": res.Analysis})
			usage = usage.Add(res.Usage)
			model = res.Model
		}
		out["parts"] = parts
		// 汇总是确定性模板（不是模型输出），因此不计入用量。
		out["summary"] = fmt.Sprintf("综合 %d 位专家结论：目标暴露面与风险项已按 P0/P1/P2 分级，修复路线图随报告交付。", len(parts))
		out["model"], out["usage"] = model, usageJSON(usage)

	default:
		res, err := analyzer.Analyze(r.Context(), task("AI 编排（单智能体）", d.Goal))
		if err != nil {
			writeAIError(w, err)
			return
		}
		out["analysis"] = res.Analysis
		out["model"], out["usage"] = res.Model, usageJSON(res.Usage)
	}
	writeJSON(w, 200, out)
}

// ── 智能体循环 ─────────────────────────────────────────────────────

// agentTools 把 tools.Invoker 适配成循环的 Tools 接缝：
// 门控、预算、超时、截断与证据仍由调用器施加。
type agentTools struct {
	s       *Server
	actor   string
	conv    string
	allowed []string
}

func (t agentTools) Call(ctx context.Context, name string, args map[string]any) (ai.ToolOutcome, error) {
	res, record := t.s.invokeTool(ctx, t.actor, t.conv, t.allowed, name, args)
	return ai.ToolOutcome{
		Summary: res.Meta.ResultSummary,
		Gated:   res.Meta.Gated,
		IsError: res.IsError,
		Details: record,
	}, nil
}

// agentFor 装配一次智能体运行。Actor/ConversationID 决定工具证据的归属。
func (s *Server) agentFor(actor, conv string, allowed []string) *ai.Agent {
	return ai.NewAgent(agentTools{s: s, actor: actor, conv: conv, allowed: allowed})
}

// agentResultJSON 把循环结果映射成 API 响应；轮数与停止原因来自模块，
// 不再用常量 1 表示「循环」。
func agentResultJSON(run ai.AgentRun) map[string]any {
	calls := make([]map[string]any, 0, len(run.Calls))
	for _, c := range run.Calls {
		if c.Outcome.Details != nil {
			calls = append(calls, c.Outcome.Details)
			continue
		}
		calls = append(calls, map[string]any{
			"tool": c.Tool, "params": c.Args, "result": c.Outcome.Summary,
			"gated": c.Outcome.Gated,
		})
	}
	return map[string]any{
		"success": run.Success, "iterations": run.Iterations, "tool_calls": calls,
		"analysis": run.Analysis, "stopped": run.Stopped, "planner": "deterministic",
		"usage": usageJSON(run.Usage),
	}
}

// handleAIAgent 自主工具循环：扫描 →（未失败时）报告。轮数受 max_iters
// 与模块上限约束；工具失败即停，结论由真实调用结果生成。
func (s *Server) handleAIAgent(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Goal     string `json:"goal"`
		MaxIters int    `json:"max_iters"`
	}
	_ = readJSON(r, &d)
	if strings.TrimSpace(d.Goal) == "" {
		writeJSON(w, 400, map[string]any{"error": "目标不能为空"})
		return
	}
	actor := userOr(currentUser(r))
	run, err := s.agentFor(actor, "ai-agent:"+genID(), nil).Run(r.Context(), ai.Goal{
		Text: d.Goal, Target: extractTarget(d.Goal), Profile: profileForGoal(d.Goal),
		Report: true, MaxIterations: d.MaxIters,
	})
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	s.Audit("ai_agent", "Agent 工具循环："+truncStr(d.Goal, 60))
	writeJSON(w, 200, agentResultJSON(run))
}

// profileForGoal 把目标文本映射成扫描配置（旧 ai.go / agents.go 各有一份，
// 现在只有这一份）。
func profileForGoal(goal string) string {
	low := strings.ToLower(goal)
	if strings.Contains(low, "web") || strings.Contains(low, "http") {
		return "web_app_audit"
	}
	return "full_pentest"
}

// ── Token 台账（只读视图；写入在分析模块的 Ledger 接缝）──────────────

func (s *Server) handleAITokens(w http.ResponseWriter, r *http.Request) {
	scope := r.URL.Query().Get("scope")
	if scope == "" {
		scope = "conversation"
	}
	agg := map[string]map[string]any{}
	for _, rec := range s.cols.ledger.List() {
		if rec["scope"] != scope {
			continue
		}
		key := fmt.Sprint(rec["scope_id"])
		e, ok := agg[key]
		if !ok {
			e = map[string]any{
				"scope_id": key, "title": rec["title"], "messages": 0, "calls": 0,
				"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0,
				"model": rec["model"], "estimated": false, "last_activity": rec["created_at"],
			}
			agg[key] = e
		}
		e["messages"] = e["messages"].(int) + 1
		e["calls"] = e["calls"].(int) + intNum(rec["calls"])
		e["prompt_tokens"] = e["prompt_tokens"].(int) + intNum(rec["prompt_tokens"])
		e["completion_tokens"] = e["completion_tokens"].(int) + intNum(rec["completion_tokens"])
		e["total_tokens"] = e["total_tokens"].(int) + intNum(rec["total_tokens"])
		e["estimated"] = e["estimated"].(bool) || boolOf(rec["estimated"])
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
	for _, rec := range s.cols.ledger.List() {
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
	for _, rec := range s.cols.ledger.List() {
		if fmt.Sprint(rec["scope_id"]) == scopeID {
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
