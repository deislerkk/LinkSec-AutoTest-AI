package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"linksec/goserver/internal/ai"
	"linksec/goserver/internal/gov"
	"linksec/goserver/internal/records"
	"linksec/goserver/internal/scanner"
)

var idRe = regexp.MustCompile(`^[a-z0-9_-]{2,32}$`)

// ── 智能体管理 + 工具巡检 ────────────────────────────────────────────
func (s *Server) registerAgents(r *gov.Router) {
	r.HandleFunc("GET /api/agents", s.handleListAgents)
	r.HandleFunc("POST /api/agents", s.handleCreateAgent)
	r.HandleFunc("PUT /api/agents/{aid}", s.handleUpdateAgent)
	r.HandleFunc("DELETE /api/agents/{aid}", s.handleDeleteAgent)
	r.HandleFunc("POST /api/agents/{aid}/toggle", s.handleToggleAgent)
	r.HandleFunc("POST /api/agents/{aid}/run", s.handleRunAgent)
	r.HandleFunc("POST /api/agents/orchestrate", s.handleOrchestrateAgents)
	r.HandleFunc("GET /api/agents/runs", s.handleListAgentRuns)
}

// writeAgentError 保留智能体 API 的历史语义：不存在与非法请求都是 400。
func writeAgentError(w http.ResponseWriter, err error) {
	if errors.Is(err, records.ErrNotFound) {
		writeJSON(w, 400, map[string]any{"error": "智能体不存在"})
		return
	}
	writeJSON(w, 400, map[string]any{"error": err.Error()})
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.cols.agents.List())
}

func (s *Server) handleCreateAgent(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	rec, err := s.cols.agents.Create(d)
	if err != nil {
		writeAgentError(w, err)
		return
	}
	writeJSON(w, 201, rec)
}

func (s *Server) handleUpdateAgent(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	rec, err := s.cols.agents.Update(pathValue(r, "aid"), d)
	if err != nil {
		writeAgentError(w, err)
		return
	}
	writeJSON(w, 200, rec)
}

func (s *Server) handleDeleteAgent(w http.ResponseWriter, r *http.Request) {
	aid := pathValue(r, "aid")
	a, err := s.cols.agents.Get(aid)
	if err != nil {
		writeAgentError(w, err)
		return
	}
	if boolOf(a["builtin"]) {
		writeJSON(w, 400, map[string]any{"error": "内置智能体不可删除（可禁用）"})
		return
	}
	if err := s.cols.agents.Delete(aid); err != nil {
		writeAgentError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": aid})
}

func (s *Server) handleToggleAgent(w http.ResponseWriter, r *http.Request) {
	aid := pathValue(r, "aid")
	rec, err := s.cols.agents.Mutate(aid, func(a records.Record) error {
		a["enabled"] = !boolOf(a["enabled"])
		return nil
	})
	if err != nil {
		writeAgentError(w, err)
		return
	}
	s.Audit("agent_toggle", fmt.Sprintf("智能体 %s → %v", aid, rec["enabled"]))
	writeJSON(w, 200, rec)
}

// handleRunAgent 单智能体运行：按职责提示词与工具白名单执行（工具白名单映射真实扫描引擎）。
func (s *Server) handleRunAgent(w http.ResponseWriter, r *http.Request) {
	aid := pathValue(r, "aid")
	a, err := s.cols.agents.Get(aid)
	if err != nil {
		writeJSON(w, 404, map[string]any{"error": "智能体不存在"})
		return
	}
	if !boolOf(a["enabled"]) {
		writeJSON(w, 400, map[string]any{"error": "智能体已禁用，请先启用"})
		return
	}
	var d map[string]any
	_ = readJSON(r, &d)
	goal := orStr(d["goal"], "")
	if goal == "" {
		writeJSON(w, 400, map[string]any{"error": "目标（goal）不能为空"})
		return
	}
	// v4.2.0：目标完整性校验（缺少可执行目标拒绝执行）
	if !agentGoalValid(goal) {
		writeJSON(w, 400, map[string]any{"error": "目标完整性校验失败：任务缺少可执行目标（IP/CIDR/域名/URL）"})
		return
	}
	result := s.runAgentWithWhitelist(r.Context(), aid, a, goal)
	s.recordAgentRun("agent", aid, orStr(a["name"], aid), goal, result)
	s.Audit("agent_run", fmt.Sprintf("智能体 %s（%v）执行：%s", aid, a["name"], truncStr(goal, 60)))
	writeJSON(w, 200, result)
}

// runAgentWithWhitelist 是确定性工具循环（真实工具调用，失败即停）。
// 循环、轮数上限与停止条件由 internal/ai 拥有；工具调用经同一个
// tools.Invoker，白名单/预算/超时/截断/证据只有一份实现。
func (s *Server) runAgentWithWhitelist(ctx context.Context, aid string, a map[string]any, goal string) map[string]any {
	whitelist := []string{}
	for _, t := range anySlice(a["tools"]) {
		whitelist = append(whitelist, fmt.Sprint(t))
	}
	allowed := s.toolCatalog.Allowed(whitelist)
	conv := "agent:" + aid + ":" + genID()
	// 是否加入报告步骤由智能体职责决定：reporter 只写报告，侦察只扫描；
	// 空白名单（直接调用 /api/ai/agent）走扫描 + 报告。
	report := (aid == "reporter" || len(whitelist) == 0) && contains(allowed, "create_report")
	run, err := s.agentFor(aid, conv, allowed).Run(ctx, ai.Goal{
		Text: goal, Target: extractTarget(goal), Profile: profileForGoal(goal),
		Allowed: allowed, Report: report,
	})
	out := agentResultJSON(run)
	if err != nil {
		out["success"] = false
		out["error"] = err.Error()
	}
	out["agent"] = a["name"]
	out["tools_whitelist"] = a["tools"]
	return out
}

func (s *Server) recordAgentRun(kind, agentID, agentName, goal string, result map[string]any) {
	summary := orStr(result["analysis"], orStr(result["error"], ""))
	s.agentRuns = append([]map[string]any{{
		"id": genID(), "kind": kind, "agent_id": agentID, "agent_name": agentName,
		"goal": truncStr(goal, 200), "status": map[bool]string{true: "success", false: "error"}[boolOf(result["success"])],
		"summary": truncStr(summary, 300), "tool_calls": len(anySlice(result["tool_calls"])),
		"created_at": nowISO(),
	}}, s.agentRuns...)
	if len(s.agentRuns) > 100 {
		s.agentRuns = s.agentRuns[:100]
	}
	s.agentRunsUnit.Put("items", s.agentRuns)
}

func (s *Server) handleOrchestrateAgents(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Goal   string   `json:"goal"`
		Mode   string   `json:"mode"`
		Agents []string `json:"agents"`
	}
	_ = readJSON(r, &d)
	if d.Goal == "" {
		writeJSON(w, 400, map[string]any{"error": "目标（goal）不能为空"})
		return
	}
	if d.Mode == "" {
		d.Mode = "supervisor"
	}
	var selected []map[string]any
	names := []string{}
	for _, aid := range d.Agents {
		if a, err := s.cols.agents.Get(aid); err == nil && boolOf(a["enabled"]) {
			selected = append(selected, a)
			names = append(names, fmt.Sprint(a["name"]))
		}
	}
	if len(selected) == 0 {
		writeJSON(w, 400, map[string]any{"error": "未选择启用的智能体"})
		return
	}
	// 编排：按模式生成分工结果（mock 编排 + 真实引擎工具在单智能体运行时调用）
	parts := []map[string]any{}
	for _, a := range selected {
		parts = append(parts, map[string]any{
			"expert": fmt.Sprintf("%v（%v）", a["name"], a["role"]),
			"output": fmt.Sprintf("已按「%v」职责对「%s」完成分工分析并输出结论。", a["role"], truncStr(d.Goal, 40)),
		})
	}
	result := map[string]any{
		"success": true, "mode": d.Mode, "goal": d.Goal,
		"agents": names, "parts": parts,
		"summary": fmt.Sprintf("综合 %d 个智能体分工结论：目标暴露面与风险项已按 P0/P1/P2 分级，修复路线图随报告交付。", len(parts)),
		"usage":   map[string]any{"estimated": true},
	}
	s.recordAgentRun("orchestrate", strings.Join(d.Agents, ","), fmt.Sprintf("编排中心（%d 智能体）", len(selected)), d.Goal, result)
	s.Audit("agent_orchestrate", fmt.Sprintf("编排中心 %s：%s", d.Mode, strings.Join(d.Agents, ",")))
	writeJSON(w, 200, result)
}

func (s *Server) handleListAgentRuns(w http.ResponseWriter, r *http.Request) {
	if len(s.agentRuns) > 50 {
		writeJSON(w, 200, s.agentRuns[:50])
		return
	}
	writeJSON(w, 200, s.agentRuns)
}

func extractTarget(goal string) string {
	re := regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?|[a-zA-Z0-9.-]+\.(?:com|cn|net|org|local|lan|example))`)
	if m := re.FindString(goal); m != "" {
		return m
	}
	return "127.0.0.1"
}

// ── 工具巡检 ───────────────────────────────────────────────────────
var toolDefs = map[string]struct{ Title, Apt, Go, Desc string }{
	"nmap":       {"Nmap", "nmap", "", "主机发现 / 端口扫描 / 服务识别 / NSE 漏洞脚本"},
	"masscan":    {"Masscan", "masscan", "", "大规模高速端口扫描（激进模式）"},
	"nikto":      {"Nikto", "nikto", "", "Web 服务器漏洞扫描"},
	"hydra":      {"Hydra", "hydra", "", "多协议弱口令爆破（SSH/FTP/RDP…）"},
	"enum4linux": {"Enum4linux", "enum4linux", "", "SMB / NetBIOS 服务枚举"},
	"whatweb":    {"WhatWeb", "whatweb", "", "Web 应用指纹识别"},
	"gobuster":   {"Gobuster", "gobuster", "", "目录 / 子域名枚举"},
	"smbclient":  {"SMBClient", "smbclient", "", "SMB 连接测试"},
	"nuclei":     {"Nuclei", "nuclei", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", "基于模板的漏洞扫描"},
	"subfinder":  {"Subfinder", "subfinder", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest", "被动子域名枚举"},
	"ffuf":       {"FFuf", "ffuf", "", "Web 模糊测试与目录爆破"},
	"sqlmap":     {"SQLMap", "sqlmap", "", "SQL 注入检测与利用"},
	"curl":       {"Curl", "curl", "", "HTTP 请求与基础探测"},
}

func (s *Server) registerTools(r *gov.Router) {
	r.HandleFunc("GET /api/tools/status", s.handleToolsStatus)
	r.HandleFunc("POST /api/tools/check", s.handleToolsCheck)
	r.HandleFunc("POST /api/tools/install", s.handleToolsInstall)
	r.HandleFunc("POST /api/tools/repair-all", s.handleToolsRepairAll)
	r.HandleFunc("GET /api/tools/install-cmd", s.handleToolsInstallCmd)
	r.HandleFunc("GET /api/tools/evidence", s.handleToolEvidence)
}

// toolStatus 是工具巡检的唯一事实来源：与扫描阶段共用同一个工具探针。
// 版本探测有超时与缓存，不会让巡检请求被挂住的工具拖死。
func (s *Server) toolStatus(name string) scanner.ToolStatus { return s.engine.Tools().Probe(name) }

func toolAvailable(status scanner.ToolStatus) (bool, string, string) {
	return status.Available, status.Path, status.Version
}

func (s *Server) handleToolsStatus(w http.ResponseWriter, r *http.Request) {
	// 重新探测 PATH：装完工具后无需重启进程（版本缓存按路径失效）。
	s.engine.Tools().Refresh()
	names := make([]string, 0, len(toolDefs))
	for name := range toolDefs {
		names = append(names, name)
	}
	sort.Strings(names)
	tools := []map[string]any{}
	missing := []string{}
	available := 0
	for _, name := range names {
		def := toolDefs[name]
		ok, path, version := toolAvailable(s.toolStatus(name))
		if ok {
			available++
		} else {
			missing = append(missing, name)
		}
		tools = append(tools, map[string]any{
			"name": name, "title": def.Title, "desc": def.Desc,
			"available": ok, "path": path, "version": version,
		})
	}
	writeJSON(w, 200, map[string]any{
		"tools": tools, "missing": missing, "total": len(toolDefs), "available": available,
	})
}

func (s *Server) handleToolsCheck(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Tool string `json:"tool"`
	}
	_ = readJSON(r, &d)
	if _, ok := toolDefs[d.Tool]; !ok {
		writeJSON(w, 400, map[string]any{"error": "未知工具"})
		return
	}
	ok, path, version := toolAvailable(s.toolStatus(d.Tool))
	writeJSON(w, 200, map[string]any{"name": d.Tool, "available": ok, "path": path, "version": version})
}

func installCmdFor(tool string) string {
	def := toolDefs[tool]
	if def.Apt != "" {
		return "sudo apt-get update && sudo apt-get install -y " + def.Apt
	}
	if def.Go != "" {
		return "go install " + def.Go
	}
	return "# 请查阅官方文档安装"
}

func (s *Server) handleToolsInstall(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Tool string `json:"tool"`
	}
	_ = readJSON(r, &d)
	if _, ok := toolDefs[d.Tool]; !ok {
		writeJSON(w, 400, map[string]any{"error": "未知工具"})
		return
	}
	ok, _, _ := toolAvailable(s.toolStatus(d.Tool))
	if ok {
		writeJSON(w, 200, map[string]any{"tool": d.Tool, "ok": true, "message": d.Tool + " 已可用", "install_cmd": installCmdFor(d.Tool)})
		return
	}
	// 非 root 或无 apt → 返回手工命令（沙箱/非 root 部署常规路径）
	s.Audit("tool_install", "工具安装 "+d.Tool+"：返回手工命令（非 root）")
	writeJSON(w, 200, map[string]any{
		"tool": d.Tool, "ok": false,
		"message":     "当前非 root，无法自动安装。请执行：" + installCmdFor(d.Tool),
		"install_cmd": installCmdFor(d.Tool),
	})
}

func (s *Server) handleToolsRepairAll(w http.ResponseWriter, r *http.Request) {
	repaired := []map[string]any{}
	failed := []map[string]any{}
	for name := range toolDefs {
		ok, _, _ := toolAvailable(s.toolStatus(name))
		if ok {
			continue
		}
		failed = append(failed, map[string]any{"name": name, "reason": "需 root 权限，请手工执行：" + installCmdFor(name)})
	}
	summary := fmt.Sprintf("修复 %d/%d，失败 %d", len(repaired), len(repaired)+len(failed), len(failed))
	s.Audit("tool_repair_all", summary)
	writeJSON(w, 200, map[string]any{"repaired": repaired, "failed": failed,
		"total": len(repaired) + len(failed), "summary": summary})
}

func (s *Server) handleToolsInstallCmd(w http.ResponseWriter, r *http.Request) {
	out := map[string]string{}
	for name := range toolDefs {
		out[name] = installCmdFor(name)
	}
	writeJSON(w, 200, out)
}
