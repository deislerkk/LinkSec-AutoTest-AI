package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"linksec/goserver/internal/scanner"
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
	writeJSON(w, 200, s.projects.List())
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
	s.projects.Put(pid, proj)
	s.Audit("project_create", "创建项目 "+fmt.Sprint(proj["name"]))
	writeJSON(w, 201, proj)
}

func (s *Server) handleGetProject(w http.ResponseWriter, r *http.Request) {
	pid := pathValue(r, "pid")
	var p map[string]any
	if !s.projects.Get(pid, &p) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) handleUpdateProject(w http.ResponseWriter, r *http.Request) {
	pid := pathValue(r, "pid")
	var p map[string]any
	if !s.projects.Get(pid, &p) {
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
	s.projects.Put(pid, p)
	writeJSON(w, 200, p)
}

func (s *Server) handleDeleteProject(w http.ResponseWriter, r *http.Request) {
	pid := pathValue(r, "pid")
	if !s.projects.Delete(pid) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": pid})
}

func (s *Server) handleProjectFacts(w http.ResponseWriter, r *http.Request) {
	pid := pathValue(r, "pid")
	var p map[string]any
	if !s.projects.Get(pid, &p) {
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
		s.projects.Put(pid, p)
	}
	writeJSON(w, 200, facts)
}

// ── 攻击链 ─────────────────────────────────────────────────────────
func (s *Server) handleListChains(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.chains.List())
}

func (s *Server) handleCreateChain(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Name      string `json:"name"`
		ProjectID string `json:"project_id"`
		Steps     []any  `json:"steps"`
		RiskLevel string `json:"risk_level"`
	}
	_ = readJSON(r, &d)
	cid := genID()
	chain := map[string]any{
		"id": cid, "name": orStr(d.Name, "未命名攻击链"), "project_id": d.ProjectID,
		"steps": d.Steps, "status": "building",
		"risk_level": orStr(d.RiskLevel, "high"), "created_at": nowISO(),
	}
	s.chains.Put(cid, chain)
	s.Audit("chain_create", "创建攻击链 "+fmt.Sprint(chain["name"]))
	writeJSON(w, 201, chain)
}

func (s *Server) handleChainOps(w http.ResponseWriter, r *http.Request) {
	cid := pathValue(r, "cid")
	var c map[string]any
	if !s.chains.Get(cid, &c) {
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
		s.chains.Put(cid, c)
		writeJSON(w, 200, c)
	case http.MethodDelete:
		s.chains.Delete(cid)
		writeJSON(w, 200, map[string]any{"deleted": cid})
	}
}

// handleChainAIAnalyze POST /api/chains/{cid}/ai-analyze：
// 攻击链 AI 分析走与 /api/ai/analyze 相同的分析入口与 Token 台账。
func (s *Server) handleChainAIAnalyze(w http.ResponseWriter, r *http.Request) {
	cid := pathValue(r, "cid")
	var c map[string]any
	if !s.chains.Get(cid, &c) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	steps, _ := json.Marshal(c["steps"])
	result, err := s.analyzePrompt("分析以下攻击链步骤，评估风险并给出改进建议：\n" + string(steps))
	if err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error()})
		return
	}
	c["ai_analysis"] = result["analysis"]
	s.chains.Put(cid, c)
	usage := result["usage"].(map[string]any)
	s.recordToken("task", cid, "攻击链分析 "+orStr(c["name"], ""), fmt.Sprint(result["model"]),
		intNum(usage["prompt_tokens"]), intNum(usage["completion_tokens"]), "攻击链 AI 分析")
	s.Audit("chain_ai_analyze", "攻击链 "+cid+" AI 分析")
	writeJSON(w, 200, result)
}

// handleChainGraph 攻击链图谱（nodes/edges 由 steps 派生）。
func (s *Server) handleChainGraph(w http.ResponseWriter, r *http.Request) {
	var c map[string]any
	if !s.chains.Get(pathValue(r, "cid"), &c) {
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
	if !s.chains.Get(cid, &c) {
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
		s.chains.Put(cid, c)
	}
	writeJSON(w, 200, steps)
}

func (s *Server) handleChainStepPut(w http.ResponseWriter, r *http.Request) {
	cid := pathValue(r, "cid")
	var c map[string]any
	if !s.chains.Get(cid, &c) {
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
	s.chains.Put(cid, c)
	writeJSON(w, 200, steps[idx])
}

// ── 知识库 / 技能包 / 任务 / 通知 ─────────────────────────────────────
func (s *Server) handleListKnowledge(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.knowledge.List())
}

func (s *Server) handleCreateKnowledge(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	kid := genID()
	d["id"] = kid
	d["created_at"] = nowISO()
	s.knowledge.Put(kid, d)
	s.Audit("knowledge_create", "新增知识 "+orStr(d["title"], kid))
	writeJSON(w, 201, d)
}

func (s *Server) handleKnowledgeSearch(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Q string `json:"q"`
	}
	_ = readJSON(r, &d)
	var hits []any
	for _, raw := range s.knowledge.List() {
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
	if !s.knowledge.Get(kid, &k) {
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
		s.knowledge.Put(kid, k)
		writeJSON(w, 200, k)
	case http.MethodDelete:
		s.knowledge.Delete(kid)
		writeJSON(w, 200, map[string]any{"deleted": kid})
	}
}

func (s *Server) handleListSkills(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.skills.List())
}

func (s *Server) handleCreateSkill(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	sid := genID()
	d["id"] = sid
	d["enabled"] = true
	d["created_at"] = nowISO()
	s.skills.Put(sid, d)
	s.Audit("skill_create", "创建技能 "+orStr(d["name"], sid))
	writeJSON(w, 201, d)
}

func (s *Server) handleSkillOps(w http.ResponseWriter, r *http.Request) {
	sid := pathValue(r, "sid")
	var k map[string]any
	if !s.skills.Get(sid, &k) {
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
		s.skills.Put(sid, k)
		writeJSON(w, 200, k)
	case http.MethodDelete:
		s.skills.Delete(sid)
		writeJSON(w, 200, map[string]any{"deleted": sid})
	}
}

func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.tasks.List())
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
	s.tasks.Put(tid, d)
	s.Audit("task_create", "创建任务 "+orStr(d["title"], tid))
	writeJSON(w, 201, d)
}

func (s *Server) handleTaskOps(w http.ResponseWriter, r *http.Request) {
	tid := pathValue(r, "tid")
	var k map[string]any
	if !s.tasks.Get(tid, &k) {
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
	s.tasks.Put(tid, k)
	writeJSON(w, 200, k)
}

func (s *Server) handleListNotifications(w http.ResponseWriter, r *http.Request) {
	items := s.notifications.List()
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
	s.notifications.Put(fmt.Sprint(n["id"]), n)
	s.Audit("notification_send", fmt.Sprintf("发送通知：%v（%v）", n["title"], n["channel"]))
	writeJSON(w, 200, n)
}

// ── 审计日志 / 漏洞状态流转 ─────────────────────────────────────────
func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	keys := s.auditUnit.Keys()
	out := make([]any, 0, len(keys))
	for i := len(keys) - 1; i >= 0; i-- { // key 以时间戳开头，倒序即最新在前
		var rec map[string]any
		if s.auditUnit.Get(keys[i], &rec) {
			out = append(out, rec)
		}
	}
	writeJSON(w, 200, map[string]any{"data": out, "total": len(out)})
}

func (s *Server) handleVulnStatus(w http.ResponseWriter, r *http.Request) {
	vid := pathValue(r, "vid")
	var d struct {
		Status string `json:"status"`
	}
	_ = readJSON(r, &d)
	// 状态机与漏洞记录同居扫描引擎；handler 只做 HTTP 码映射。
	v, err := s.engine.SetVulnStatus(vid, d.Status)
	switch {
	case errors.Is(err, scanner.ErrNoVuln):
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	case errors.Is(err, scanner.ErrBadVulnStatus):
		writeJSON(w, 400, map[string]any{"error": "非法状态"})
		return
	case err != nil:
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	s.Audit("vuln_status", "漏洞 "+vid+" 状态 → "+d.Status)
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
