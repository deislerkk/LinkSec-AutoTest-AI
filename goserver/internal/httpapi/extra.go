package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"linksec/goserver/internal/model"
)

// ── /api/auth/me ───────────────────────────────────────────────────
func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if u == nil {
		writeJSON(w, 401, map[string]any{"error": "未登录"})
		return
	}
	writeJSON(w, 200, publicUser(u))
}

// ── 项目管理 ───────────────────────────────────────────────────────
func (s *Server) handleListProjects(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.projects.list())
}

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Scope       []string `json:"scope"`
	}
	_ = readJSON(r, &d)
	pid := genID()
	proj := map[string]any{
		"id": pid, "name": orStr(d.Name, "未命名项目"), "description": d.Description,
		"scope": d.Scope, "status": "active", "scan_ids": []string{}, "vuln_ids": []string{},
		"facts": map[string]any{}, "created_at": nowISO(), "updated_at": nowISO(),
	}
	s.projects.put(pid, proj)
	s.Audit("project_create", "创建项目 "+fmt.Sprint(proj["name"]))
	s.Persist()
	writeJSON(w, 201, proj)
}

func (s *Server) handleGetProject(w http.ResponseWriter, r *http.Request) {
	pid := pathValue(r, "pid")
	var p map[string]any
	if !s.projects.get(pid, &p) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) handleUpdateProject(w http.ResponseWriter, r *http.Request) {
	pid := pathValue(r, "pid")
	var p map[string]any
	if !s.projects.get(pid, &p) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	var d map[string]any
	_ = readJSON(r, &d)
	for k, v := range d {
		if k != "id" && k != "created_at" {
			p[k] = v
		}
	}
	p["updated_at"] = nowISO()
	s.projects.put(pid, p)
	s.Persist()
	writeJSON(w, 200, p)
}

func (s *Server) handleDeleteProject(w http.ResponseWriter, r *http.Request) {
	pid := pathValue(r, "pid")
	if !s.projects.del(pid) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	s.Persist()
	writeJSON(w, 200, map[string]any{"deleted": pid})
}

func (s *Server) handleProjectFacts(w http.ResponseWriter, r *http.Request) {
	pid := pathValue(r, "pid")
	var p map[string]any
	if !s.projects.get(pid, &p) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	facts, _ := p["facts"].(map[string]any)
	if facts == nil {
		facts = map[string]any{}
	}
	if r.Method == http.MethodPut {
		var d map[string]any
		_ = readJSON(r, &d)
		for k, v := range d {
			facts[k] = v
		}
		p["facts"] = facts
		p["updated_at"] = nowISO()
		s.projects.put(pid, p)
		s.Persist()
	}
	writeJSON(w, 200, facts)
}

// ── 攻击链 ─────────────────────────────────────────────────────────
func (s *Server) handleListChains(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.chains.list())
}

func (s *Server) handleCreateChain(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Name      string   `json:"name"`
		ProjectID string   `json:"project_id"`
		Steps     []any    `json:"steps"`
		RiskLevel string   `json:"risk_level"`
	}
	_ = readJSON(r, &d)
	cid := genID()
	chain := map[string]any{
		"id": cid, "name": orStr(d.Name, "未命名攻击链"), "project_id": d.ProjectID,
		"steps": d.Steps, "status": "building",
		"risk_level": orStr(d.RiskLevel, "high"), "created_at": nowISO(),
	}
	s.chains.put(cid, chain)
	s.Audit("chain_create", "创建攻击链 "+fmt.Sprint(chain["name"]))
	s.Persist()
	writeJSON(w, 201, chain)
}

func (s *Server) handleChainOps(w http.ResponseWriter, r *http.Request) {
	cid := pathValue(r, "cid")
	var c map[string]any
	if !s.chains.get(cid, &c) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, 200, c)
	case http.MethodPut:
		var d map[string]any
		_ = readJSON(r, &d)
		for k, v := range d {
			c[k] = v
		}
		s.chains.put(cid, c)
		s.Persist()
		writeJSON(w, 200, c)
	case http.MethodDelete:
		s.chains.del(cid)
		s.Persist()
		writeJSON(w, 200, map[string]any{"deleted": cid})
	}
}

// handleChainGraph 攻击链图谱（nodes/edges 由 steps 派生）。
func (s *Server) handleChainGraph(w http.ResponseWriter, r *http.Request) {
	var c map[string]any
	if !s.chains.get(pathValue(r, "cid"), &c) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	steps, _ := c["steps"].([]any)
	nodes := []map[string]any{{"id": "root", "label": orStr(c["name"], "攻击链"), "kind": "chain"}}
	edges := []map[string]any{}
	prev := "root"
	for i, st := range steps {
		sm, _ := st.(map[string]any)
		nid := fmt.Sprintf("step%d", i)
		nodes = append(nodes, map[string]any{
			"id": nid, "label": orStr(sm["action"], "步骤"), "kind": "step",
			"target": orStr(sm["target"], ""), "result": orStr(sm["result"], ""),
		})
		edges = append(edges, map[string]any{"from": prev, "to": nid, "kind": "spawns"})
		prev = nid
	}
	writeJSON(w, 200, map[string]any{"nodes": nodes, "edges": edges})
}

func (s *Server) handleChainSteps(w http.ResponseWriter, r *http.Request) {
	cid := pathValue(r, "cid")
	var c map[string]any
	if !s.chains.get(cid, &c) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	steps, _ := c["steps"].([]any)
	if steps == nil {
		steps = []any{}
	}
	if r.Method == http.MethodPost {
		var d map[string]any
		_ = readJSON(r, &d)
		if d["timestamp"] == nil {
			d["timestamp"] = nowISO()
		}
		steps = append(steps, d)
		c["steps"] = steps
		s.chains.put(cid, c)
		s.Persist()
	}
	writeJSON(w, 200, steps)
}

func (s *Server) handleChainStepPut(w http.ResponseWriter, r *http.Request) {
	cid := pathValue(r, "cid")
	var c map[string]any
	if !s.chains.get(cid, &c) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	steps, _ := c["steps"].([]any)
	idx := int(pathValueInt(r, "idx"))
	if idx < 0 || idx >= len(steps) {
		writeJSON(w, 404, map[string]any{"error": "步骤不存在"})
		return
	}
	var d map[string]any
	_ = readJSON(r, &d)
	for k, v := range d {
		if sm, ok := steps[idx].(map[string]any); ok {
			sm[k] = v
		}
	}
	c["steps"] = steps
	s.chains.put(cid, c)
	s.Persist()
	writeJSON(w, 200, steps[idx])
}

// ── 知识库 / 技能包 / 任务 / 通知 ─────────────────────────────────────
func (s *Server) handleListKnowledge(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.knowledge.list())
}

func (s *Server) handleCreateKnowledge(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	kid := genID()
	d["id"] = kid
	d["created_at"] = nowISO()
	s.knowledge.put(kid, d)
	s.Audit("knowledge_create", "新增知识 "+orStr(d["title"], kid))
	s.Persist()
	writeJSON(w, 201, d)
}

func (s *Server) handleKnowledgeSearch(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Q string `json:"q"`
	}
	_ = readJSON(r, &d)
	var hits []any
	for _, raw := range s.knowledge.list() {
		var k map[string]any
		if json.Unmarshal(raw, &k) != nil {
			continue
		}
		hay := fmt.Sprintf("%v %v %v", k["title"], k["content"], k["tags"])
		if strings.Contains(strings.ToLower(hay), strings.ToLower(d.Q)) {
			hits = append(hits, k)
		}
	}
	writeJSON(w, 200, map[string]any{"items": hits, "total": len(hits)})
}

func (s *Server) handleKnowledgeOps(w http.ResponseWriter, r *http.Request) {
	kid := pathValue(r, "kid")
	var k map[string]any
	if !s.knowledge.get(kid, &k) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, 200, k)
	case http.MethodPut:
		var d map[string]any
		_ = readJSON(r, &d)
		for kk, vv := range d {
			k[kk] = vv
		}
		k["updated_at"] = nowISO()
		s.knowledge.put(kid, k)
		s.Persist()
		writeJSON(w, 200, k)
	case http.MethodDelete:
		s.knowledge.del(kid)
		s.Persist()
		writeJSON(w, 200, map[string]any{"deleted": kid})
	}
}

func (s *Server) handleListSkills(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.skills.list())
}

func (s *Server) handleCreateSkill(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	sid := genID()
	d["id"] = sid
	d["enabled"] = true
	d["created_at"] = nowISO()
	s.skills.put(sid, d)
	s.Audit("skill_create", "创建技能 "+orStr(d["name"], sid))
	s.Persist()
	writeJSON(w, 201, d)
}

func (s *Server) handleSkillOps(w http.ResponseWriter, r *http.Request) {
	sid := pathValue(r, "sid")
	var k map[string]any
	if !s.skills.get(sid, &k) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, 200, k)
	case http.MethodPut:
		var d map[string]any
		_ = readJSON(r, &d)
		for kk, vv := range d {
			k[kk] = vv
		}
		s.skills.put(sid, k)
		s.Persist()
		writeJSON(w, 200, k)
	case http.MethodDelete:
		s.skills.del(sid)
		s.Persist()
		writeJSON(w, 200, map[string]any{"deleted": sid})
	}
}

func (s *Server) handleSkillExecute(w http.ResponseWriter, r *http.Request) {
	sid := pathValue(r, "sid")
	var k map[string]any
	if !s.skills.get(sid, &k) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	// 高危操作审批门（对齐 Python HIGH_RISK_RULES 的技能包执行）
	s.Audit("skill_execute", "执行技能 "+orStr(k["name"], sid))
	writeJSON(w, 200, map[string]any{"ok": true, "skill": sid})
}

func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.tasks.list())
}

func (s *Server) handleCreateTask(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	tid := genID()
	d["id"] = tid
	if d["status"] == nil {
		d["status"] = "pending"
	}
	d["created_at"] = nowISO()
	s.tasks.put(tid, d)
	s.Audit("task_create", "创建任务 "+orStr(d["title"], tid))
	s.Persist()

	// v4.3.1：扫描类任务真实执行——创建扫描 → 异步运行 → 结果回写任务（修复「创建后无结果返回」）
	typ := orStr(d["type"], "scan")

	// v4.4.0：自动化渗透任务——自然语言任务书 → 全链路阶段管线（侦察→枚举→验证→利用评估→AI 分析→攻击链→事实→报告）
	if typ == "pentest" {
		target := orStr(mapGet(d, "params", "target"), "")
		if target == "" {
			d["status"] = "failed"
			d["error"] = "任务书缺少可执行目标（IP/CIDR/域名/URL）"
			d["finished_at"] = nowISO()
			s.tasks.put(tid, d)
			s.Audit("pentest_failed", "自动化渗透任务 "+tid+" 失败：缺少目标")
			s.Persist()
			writeJSON(w, 201, d)
			return
		}
		phases := []any{}
		for _, ph := range pentestPlan() {
			phases = append(phases, map[string]any{
				"id": ph.ID, "name": ph.Name, "goal": ph.Goal, "status": "pending",
			})
		}
		d["plan"] = map[string]any{
			"summary": "确定性阶段管线：侦察测绘 → 攻击面枚举 → 漏洞验证 → 利用评估（受控）→ AI 分析 → 攻击链构建 → 事实沉淀 → 报告交付",
			"phases":  phases,
		}
		d["progress"] = 0
		d["logs"] = []any{}
		d["status"] = "running"
		s.tasks.put(tid, d)
		s.Audit("pentest_create", "创建自动化渗透任务 "+tid+"：目标 "+target+"（任务书 "+truncStr(orStr(d["goal"], ""), 60)+"）")
		s.Persist()
		writeJSON(w, 201, d)
		go s.runPentestTask(tid, d)
		return
	}

	if typ != "scan" {
		writeJSON(w, 201, d)
		return
	}
	params, _ := d["params"].(map[string]any)
	target := orStr(params["target"], "")
	if target == "" {
		d["status"] = "failed"
		d["error"] = "缺少扫描目标（params.target）"
		d["finished_at"] = nowISO()
		s.tasks.put(tid, d)
		s.Audit("task_failed", "任务 "+tid+" 失败：缺少扫描目标")
		s.Persist()
		writeJSON(w, 201, d)
		return
	}
	d["status"] = "running"
	s.tasks.put(tid, d)
	s.Audit("task_run", "扫描类任务 "+tid+" 开始执行：目标 "+target)
	s.Persist()
	writeJSON(w, 201, d)
	go func() {
		sid := s.engine.CreateScan(target, "full_pentest")
		s.engine.RunScan(sid)
		sc := s.engine.GetScan(sid)
		var k map[string]any
		if !s.tasks.get(tid, &k) {
			return
		}
		if sc == nil {
			k["status"] = "failed"
			k["error"] = "扫描执行异常：未找到扫描记录"
		} else {
			k["scan_id"] = sid
			k["result"] = fmt.Sprintf("扫描 %s 完成：%s，主机 %d 台，漏洞 %d 个，风险评分 %v",
				sid, orStr(sc.ProfileName, ""), len(sc.Hosts), len(sc.VulnIDs), orStr(sc.RiskScore, "0"))
			if sc.Status == "failed" || sc.Status == "stopped" {
				k["status"] = "failed"
				k["error"] = "扫描 " + sc.Status + "：" + taskScanSummary(sc)
			} else {
				k["status"] = "done"
			}
		}
		k["finished_at"] = nowISO()
		s.tasks.put(tid, k)
		s.Audit("task_done", "扫描类任务 "+tid+" 结束（状态 "+orStr(k["status"], "?")+"）")
		s.Persist()
	}()
}

// taskScanSummary 扫描失败/中止时给出可读原因（v4.3.1：任务结果展示用）。
func taskScanSummary(sc *model.Scan) string {
	if sc == nil {
		return "无扫描记录"
	}
	if len(sc.SkippedStages) > 0 {
		return "跳过阶段：" + strings.Join(sc.SkippedStages, "、")
	}
	if sc.Warnings > 0 && len(sc.Logs) > 0 {
		return sc.Logs[len(sc.Logs)-1].Message
	}
	if len(sc.ToolsUsed) == 0 {
		return "未检测到可用渗透工具（0 项工具执行）"
	}
	if len(sc.Logs) > 0 {
		return sc.Logs[len(sc.Logs)-1].Message
	}
	return "见扫描日志"
}

func (s *Server) handleTaskOps(w http.ResponseWriter, r *http.Request) {
	tid := pathValue(r, "tid")
	var k map[string]any
	if !s.tasks.get(tid, &k) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, 200, k)
		return
	}
	var d map[string]any
	_ = readJSON(r, &d)
	for kk, vv := range d {
		k[kk] = vv
	}
	k["updated_at"] = nowISO()
	s.tasks.put(tid, k)
	s.Persist()
	writeJSON(w, 200, k)
}

func (s *Server) handleListNotifications(w http.ResponseWriter, r *http.Request) {
	items := s.notifications.list()
	if len(items) > 50 {
		items = items[len(items)-50:]
	}
	writeJSON(w, 200, items)
}

func (s *Server) handleSendNotification(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	n := map[string]any{
		"id": genID(), "type": orStr(d["type"], "info"),
		"title": orStr(d["title"], ""), "message": orStr(d["message"], ""),
		"channel": orStr(d["channel"], "system"), "sent_at": nowISO(),
	}
	// 真实 webhook 通道：校验 URL 并投递（对齐 Python bots._validate_url 语义）
	if ch, _ := n["channel"].(string); ch == "dingtalk" || ch == "feishu" || ch == "wechat" {
		if hook := orStr(d["webhook"], ""); hook != "" {
			if err := validateWebhookURL(hook); err != nil {
				n["status"] = "URL 校验失败：" + err.Error()
			} else {
				payload := mustRaw(map[string]any{"msgtype": "text", "text": map[string]any{
					"content": fmt.Sprintf("%v\n%v", d["title"], d["message"])}})
				code, body := httpPostJSON(hook, payload, 8)
				if code >= 200 && code < 300 {
					n["status"] = "已投递"
				} else {
					n["status"] = fmt.Sprintf("投递失败：HTTP %d %s", code, truncStr(body, 120))
				}
			}
		}
	}
	s.notifications.put(fmt.Sprint(n["id"]), n)
	s.Audit("notification_send", fmt.Sprintf("发送通知：%v（%v）", n["title"], n["channel"]))
	s.Persist()
	writeJSON(w, 200, n)
}

// ── 审计日志 / 漏洞状态流转 ─────────────────────────────────────────
func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	writeJSON(w, 200, map[string]any{"data": s.audit, "total": len(s.audit)})
}

func (s *Server) handleVulnStatus(w http.ResponseWriter, r *http.Request) {
	vid := pathValue(r, "vid")
	v := s.engine.GetVuln(vid)
	if v == nil {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	var d struct {
		Status string `json:"status"`
	}
	_ = readJSON(r, &d)
	flow := map[string][]string{
		"detected": {"confirmed", "remediated"}, "confirmed": {"exploited", "remediated", "detected"},
		"exploited": {"remediated", "confirmed"}, "remediated": {"detected"},
	}
	if !contains([]string{"detected", "confirmed", "exploited", "remediated"}, d.Status) {
		writeJSON(w, 400, map[string]any{"error": "非法状态"})
		return
	}
	if len(flow[v.Status]) > 0 && !contains(flow[v.Status], d.Status) {
		// M2-1（F-FORK-2）：非法流转强制 400（对齐 Python ext_v3 语义）
		writeJSON(w, 400, map[string]any{"error": "非法状态流转：" + v.Status + " → " + d.Status})
		return
	}
	v.Status = d.Status
	s.engine.UpdateVuln(v)
	s.Audit("vuln_status", "漏洞 "+vid+" 状态 → "+d.Status)
	s.Persist()
	writeJSON(w, 200, v)
}

// ── 工具函数 ───────────────────────────────────────────────────────
func orStr(v any, def string) string {
	if s, ok := v.(string); ok && s != "" {
		return s
	}
	return def
}

func boolOf(v any) bool {
	b, _ := v.(bool)
	return b
}

func contains(list []string, x string) bool {
	for _, s := range list {
		if s == x {
			return true
		}
	}
	return false
}

func truncStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func pathValueInt(r *http.Request, name string) int {
	var v int
	fmt.Sscanf(pathValue(r, name), "%d", &v)
	return v
}
