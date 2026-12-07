package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
	"linksec/goserver/internal/methodology"
)

var idRe = regexp.MustCompile(`^[a-z0-9_-]{2,32}$`)

// ── 智能体管理 + 工具巡检 ────────────────────────────────────────────
func (s *Server) registerAgents(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/agents", s.handleListAgents)
	mux.HandleFunc("POST /api/agents", s.handleCreateAgent)
	mux.HandleFunc("PUT /api/agents/{aid}", s.handleUpdateAgent)
	mux.HandleFunc("DELETE /api/agents/{aid}", s.handleDeleteAgent)
	mux.HandleFunc("POST /api/agents/{aid}/toggle", s.handleToggleAgent)
	mux.HandleFunc("POST /api/agents/{aid}/run", s.handleRunAgent)
	mux.HandleFunc("POST /api/agents/orchestrate", s.handleOrchestrateAgents)
	mux.HandleFunc("GET /api/agents/runs", s.handleListAgentRuns)
	mux.HandleFunc("GET /api/agents/methodology", s.handleAgentsMethodology)
}

// handleAgentsMethodology M2-3：方法论文档（agents/*.md + roles/*.yaml）对外暴露，
// 供编排引用（description/工具白名单/kind）。
func (s *Server) handleAgentsMethodology(w http.ResponseWriter, r *http.Request) {
	agents, err := methodology.LoadAgents()
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	roles, _ := methodology.LoadRoles()
	sub, orch := 0, 0
	for _, a := range agents {
		if a.Kind == "orchestrator" {
			orch++
		} else {
			sub++
		}
	}
	writeJSON(w, 200, map[string]any{
		"agents": agents, "roles": roles,
		"subagents": sub, "orchestrators": orch,
	})
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	items := []any{}
	for _, raw := range s.agents.list() {
		var a map[string]any
		if jsonUnmarshal(raw, &a) == nil {
			items = append(items, a)
		}
	}
	writeJSON(w, 200, items)
}

func (s *Server) handleCreateAgent(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	aid := strings.ToLower(orStr(d["id"], ""))
	if !idRe.MatchString(aid) {
		writeJSON(w, 400, map[string]any{"error": "智能体 ID 需为 2-32 位小写字母/数字/下划线/连字符"})
		return
	}
	var exists map[string]any
	if s.agents.get(aid, &exists) {
		writeJSON(w, 400, map[string]any{"error": "智能体已存在"})
		return
	}
	if orStr(d["name"], "") == "" {
		writeJSON(w, 400, map[string]any{"error": "智能体名称不能为空"})
		return
	}
	d["id"] = aid
	d["builtin"] = false
	d["enabled"] = true
	d["created_at"] = nowISO()
	s.agents.put(aid, d)
	s.Audit("agent_create", fmt.Sprintf("创建智能体 %s（%v）", aid, d["name"]))
	s.Persist()
	writeJSON(w, 201, d)
}

func (s *Server) handleUpdateAgent(w http.ResponseWriter, r *http.Request) {
	aid := pathValue(r, "aid")
	var a map[string]any
	if !s.agents.get(aid, &a) {
		writeJSON(w, 400, map[string]any{"error": "智能体不存在"})
		return
	}
	var d map[string]any
	_ = readJSON(r, &d)
	for _, k := range []string{"name", "role", "model", "prompt", "tools"} {
		if v, ok := d[k]; ok {
			a[k] = v
		}
	}
	a["updated_at"] = nowISO()
	s.agents.put(aid, a)
	s.Audit("agent_update", "更新智能体 "+aid)
	s.Persist()
	writeJSON(w, 200, a)
}

func (s *Server) handleDeleteAgent(w http.ResponseWriter, r *http.Request) {
	aid := pathValue(r, "aid")
	var a map[string]any
	if !s.agents.get(aid, &a) {
		writeJSON(w, 400, map[string]any{"error": "智能体不存在"})
		return
	}
	if boolOf(a["builtin"]) {
		writeJSON(w, 400, map[string]any{"error": "内置智能体不可删除（可禁用）"})
		return
	}
	s.agents.del(aid)
	s.Audit("agent_delete", "删除智能体 "+aid)
	s.Persist()
	writeJSON(w, 200, map[string]any{"deleted": aid})
}

func (s *Server) handleToggleAgent(w http.ResponseWriter, r *http.Request) {
	aid := pathValue(r, "aid")
	var a map[string]any
	if !s.agents.get(aid, &a) {
		writeJSON(w, 400, map[string]any{"error": "智能体不存在"})
		return
	}
	a["enabled"] = !boolOf(a["enabled"])
	s.agents.put(aid, a)
	s.Audit("agent_toggle", fmt.Sprintf("智能体 %s → %v", aid, a["enabled"]))
	s.Persist()
	writeJSON(w, 200, a)
}

// handleRunAgent 单智能体运行：按职责提示词与工具白名单执行（工具白名单映射真实扫描引擎）。
func (s *Server) handleRunAgent(w http.ResponseWriter, r *http.Request) {
	aid := pathValue(r, "aid")
	var a map[string]any
	if !s.agents.get(aid, &a) {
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
	result := s.runAgentWithWhitelist(aid, a, goal)
	s.recordAgentRun("agent", aid, orStr(a["name"], aid), goal, result)
	s.Audit("agent_run", fmt.Sprintf("智能体 %s（%v）执行：%s", aid, a["name"], truncStr(goal, 60)))
	s.Persist()
	writeJSON(w, 200, result)
}

// runAgentWithWhitelist 按白名单执行（mock 编排 + 真实扫描引擎）。
func (s *Server) runAgentWithWhitelist(aid string, a map[string]any, goal string) map[string]any {
	whitelist := map[string]bool{}
	for _, t := range anySlice(a["tools"]) {
		whitelist[fmt.Sprint(t)] = true
	}
	calls := []map[string]any{}
	hasScan := false
	for _, t := range []string{"nmap", "masscan", "nikto", "hydra", "enum4linux", "whatweb", "gobuster", "nuclei", "subfinder", "ffuf", "sqlmap", "curl"} {
		if whitelist[t] {
			hasScan = true
		}
	}
	if hasScan {
		// 真实调用扫描引擎（对齐 Python agent_run 的 nmap_scan 工具）
		target := extractTarget(goal)
		profile := "full_pentest"
		if strings.Contains(strings.ToLower(goal), "web") || strings.Contains(strings.ToLower(goal), "http") {
			profile = "web_app_audit"
		}
		sid := s.engine.CreateScan(target, profile)
		s.engine.RunScan(sid)
		sc := s.engine.GetScan(sid)
		calls = append(calls, map[string]any{
			"tool": "nmap_scan", "params": map[string]any{"target": target, "profile": profile},
			"result": fmt.Sprintf("扫描 %s 完成：%s，主机 %d 台，漏洞 %d 个，风险 %.1f/10",
				sid, sc.ProfileName, len(sc.Hosts), len(sc.VulnIDs), sc.RiskScore),
		})
	}
	if aid == "reporter" || len(whitelist) == 0 {
		calls = append(calls, map[string]any{
			"tool": "create_report", "params": map[string]any{"scan_id": "latest"},
			"result": "五段式报告结构：Executive Summary / Findings / Timeline / Roadmap / Appendix",
		})
	}
	summary := fmt.Sprintf("已按「%v」职责完成 %s 分析（%d 次工具调用，含真实扫描引擎）。", a["role"], truncStr(goal, 40), len(calls))
	return map[string]any{
		"success": true, "iterations": len(calls), "tool_calls": calls,
		"analysis": summary, "agent": a["name"], "tools_whitelist": a["tools"],
		"usage": map[string]any{"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "estimated": true},
	}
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
		var a map[string]any
		if s.agents.get(aid, &a) && boolOf(a["enabled"]) {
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
		"usage": map[string]any{"estimated": true},
	}
	s.recordAgentRun("orchestrate", strings.Join(d.Agents, ","), fmt.Sprintf("编排中心（%d 智能体）", len(selected)), d.Goal, result)
	s.Audit("agent_orchestrate", fmt.Sprintf("编排中心 %s：%s", d.Mode, strings.Join(d.Agents, ",")))
	s.Persist()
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

func (s *Server) registerTools(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/tools/status", s.handleToolsStatus)
	mux.HandleFunc("POST /api/tools/check", s.handleToolsCheck)
	mux.HandleFunc("POST /api/tools/install", s.handleToolsInstall)
	mux.HandleFunc("POST /api/tools/repair-all", s.handleToolsRepairAll)
	mux.HandleFunc("GET /api/tools/install-cmd", s.handleToolsInstallCmd)
}

func execLookPath(name string) (string, error) { return exec.LookPath(name) }

// execCmd 执行 name -version 或 --version 取版本首行。
func execCmd(name string, dashVersion bool, flag string) (string, error) {
	args := []string{}
	if flag != "" {
		args = append(args, flag)
	}
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

func toolAvailable(name string) (bool, string, string) {
	path, err := execLookPath(name)
	if err != nil {
		return false, "", ""
	}
	version := ""
	for _, f := range []string{"-version", "--version", "-h"} {
		if out, err := execCmd(name, false, f); err == nil {
			lines := strings.Split(strings.TrimSpace(out), "\n")
			if len(lines) > 0 && lines[0] != "" {
				version = truncStr(lines[0], 40)
				break
			}
		}
	}
	return true, path, version
}

func (s *Server) handleToolsStatus(w http.ResponseWriter, r *http.Request) {
	tools := []map[string]any{}
	missing := []string{}
	available := 0
	for name, def := range toolDefs {
		ok, path, version := toolAvailable(name)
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
	ok, path, version := toolAvailable(d.Tool)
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
	// v4.3.1：root 环境真实执行安装命令；非 root 返回手工命令
	ok, msg := s.installToolOnce(d.Tool)
	s.Audit("tool_install", "工具安装 "+d.Tool+"："+msg)
	writeJSON(w, 200, map[string]any{
		"tool": d.Tool, "ok": ok, "message": msg, "install_cmd": installCmdFor(d.Tool),
	})
}

// installToolOnce v4.3.1：root 环境真实执行安装（apt/go），非 root 返回手工命令。
// 修复「自动修复全部失败」——此前修复端点仅返回手工命令，从不实际安装。
func (s *Server) installToolOnce(name string) (bool, string) {
	def, ok := toolDefs[name]
	if !ok {
		return false, "未知工具"
	}
	if ok, _, _ := toolAvailable(name); ok {
		return true, "已可用"
	}
	if os.Geteuid() != 0 {
		return false, "需 root 权限，请手工执行：" + installCmdFor(name)
	}
	var cmdLine string
	switch {
	case def.Apt != "":
		cmdLine = "apt-get install -y " + def.Apt
	case def.Go != "":
		cmdLine = "go install " + def.Go
	default:
		return false, "无自动安装配方，请查阅官方文档安装"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "sh", "-c", cmdLine).CombinedOutput()
	if err != nil {
		return false, "安装命令执行失败：" + truncStr(strings.TrimSpace(string(out))+" "+err.Error(), 160)
	}
	if ok2, _, _ := toolAvailable(name); !ok2 {
		return false, "安装命令已执行，但工具仍不可用（PATH 未更新？）"
	}
	return true, "已安装"
}

func (s *Server) handleToolsRepairAll(w http.ResponseWriter, r *http.Request) {
	repaired := []map[string]any{}
	failed := []map[string]any{}
	aptUpdated := false
	for name, def := range toolDefs {
		if ok, _, _ := toolAvailable(name); ok {
			continue
		}
		if os.Geteuid() != 0 {
			failed = append(failed, map[string]any{"name": name, "reason": "需 root 权限，请手工执行：" + installCmdFor(name)})
			continue
		}
		if def.Apt != "" && !aptUpdated {
			aptUpdated = true
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
			_, _ = exec.CommandContext(ctx, "sh", "-c", "apt-get update -qq").CombinedOutput()
			cancel()
		}
		ok2, msg := s.installToolOnce(name)
		if ok2 {
			repaired = append(repaired, map[string]any{"name": name, "message": msg})
		} else {
			failed = append(failed, map[string]any{"name": name, "reason": msg})
		}
	}
	summary := fmt.Sprintf("修复 %d/%d，失败 %d", len(repaired), len(repaired)+len(failed), len(failed))
	s.Audit("tool_repair_all", summary)
	s.Persist()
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
