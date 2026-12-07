package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"linksec/goserver/internal/ai"
	"linksec/goserver/internal/records"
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
	writeJSON(w, 200, s.cols.projects.List())
}

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Scope       []string `json:"scope"`
	}
	_ = readJSON(r, &d)
	proj, err := s.cols.projects.Create(records.Record{
		"name": d.Name, "description": d.Description, "scope": d.Scope,
	})
	if err != nil {
		writeRecordError(w, err)
		return
	}
	writeJSON(w, 201, proj)
}

func (s *Server) handleProjectFacts(w http.ResponseWriter, r *http.Request) {
	pid := pathValue(r, "pid")
	if r.Method != http.MethodPut {
		proj, err := s.cols.projects.Get(pid)
		if err != nil {
			writeRecordError(w, err)
			return
		}
		facts, _ := proj["facts"].(map[string]any)
		if facts == nil {
			facts = map[string]any{}
		}
		writeJSON(w, 200, facts)
		return
	}

	var d map[string]any
	_ = readJSON(r, &d)
	proj, err := s.cols.projects.Mutate(pid, func(rec records.Record) error {
		facts, _ := rec["facts"].(map[string]any)
		if facts == nil {
			facts = map[string]any{}
		}
		for k, v := range d {
			facts[k] = v
		}
		rec["facts"] = facts
		return nil
	})
	if err != nil {
		writeRecordError(w, err)
		return
	}
	facts, _ := proj["facts"].(map[string]any)
	writeJSON(w, 200, facts)
}

// ── 攻击链 ─────────────────────────────────────────────────────────
func (s *Server) handleListChains(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.cols.chains.List())
}

func (s *Server) handleCreateChain(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Name      string `json:"name"`
		ProjectID string `json:"project_id"`
		Steps     []any  `json:"steps"`
		RiskLevel string `json:"risk_level"`
	}
	_ = readJSON(r, &d)
	chain, err := s.cols.chains.Create(records.Record{
		"name": d.Name, "project_id": d.ProjectID,
		"steps": d.Steps, "risk_level": d.RiskLevel,
	})
	if err != nil {
		writeRecordError(w, err)
		return
	}
	writeJSON(w, 201, chain)
}

// handleChainAIAnalyze POST /api/chains/{cid}/ai-analyze：
// 攻击链 AI 分析走与 /api/ai/analyze 相同的分析入口与 Token 台账。
func (s *Server) handleChainAIAnalyze(w http.ResponseWriter, r *http.Request) {
	cid := pathValue(r, "cid")
	chain, err := s.cols.chains.Get(cid)
	if err != nil {
		writeRecordError(w, err)
		return
	}
	steps, _ := json.Marshal(chain["steps"])
	res, err := s.aiAnalyzer().Analyze(r.Context(), ai.Task{
		Scope: "task", ScopeID: cid, Title: "攻击链分析 " + orStr(chain["name"], ""),
		Note: "攻击链 AI 分析", Prompt: "分析以下攻击链步骤，评估风险并给出改进建议：\n" + string(steps),
	})
	if err != nil {
		writeAIError(w, err)
		return
	}
	if _, err := s.cols.chains.Mutate(cid, func(rec records.Record) error {
		rec["ai_analysis"] = res.Analysis
		return nil
	}); err != nil {
		writeRecordError(w, err)
		return
	}
	s.Audit("chain_ai_analyze", "攻击链 "+cid+" AI 分析")
	writeJSON(w, 200, map[string]any{
		"success": true, "analysis": res.Analysis, "model": res.Model, "usage": usageJSON(res.Usage),
	})
}

// handleChainGraph 攻击链图谱（nodes/edges 由 steps 派生）。
func (s *Server) handleChainGraph(w http.ResponseWriter, r *http.Request) {
	chain, err := s.cols.chains.Get(pathValue(r, "cid"))
	if err != nil {
		writeRecordError(w, err)
		return
	}
	steps, _ := chain["steps"].([]any)
	nodes := []map[string]any{{"id": "root", "label": orStr(chain["name"], "攻击链"), "kind": "chain"}}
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
	if r.Method == http.MethodPost {
		var step map[string]any
		_ = readJSON(r, &step)
		if step["timestamp"] == nil {
			step["timestamp"] = nowISO()
		}
		chain, err := s.cols.chains.Mutate(cid, func(rec records.Record) error {
			steps, _ := rec["steps"].([]any)
			rec["steps"] = append(steps, step)
			return nil
		})
		if err != nil {
			writeRecordError(w, err)
			return
		}
		steps, _ := chain["steps"].([]any)
		writeJSON(w, 200, steps)
		return
	}
	chain, err := s.cols.chains.Get(cid)
	if err != nil {
		writeRecordError(w, err)
		return
	}
	steps, _ := chain["steps"].([]any)
	if steps == nil {
		steps = []any{}
	}
	writeJSON(w, 200, steps)
}

// errChainStepMissing 表示攻击链步骤下标越界（HTTP 404，不是记录不存在）。
var errChainStepMissing = errors.New("步骤不存在")

func (s *Server) handleChainStepPut(w http.ResponseWriter, r *http.Request) {
	cid := pathValue(r, "cid")
	idx := int(pathValueInt(r, "idx"))
	var d map[string]any
	_ = readJSON(r, &d)
	var updated any
	_, err := s.cols.chains.Mutate(cid, func(rec records.Record) error {
		steps, _ := rec["steps"].([]any)
		if idx < 0 || idx >= len(steps) {
			return errChainStepMissing
		}
		if sm, ok := steps[idx].(map[string]any); ok {
			for k, v := range d {
				sm[k] = v
			}
			updated = sm
		}
		return nil
	})
	if errors.Is(err, errChainStepMissing) {
		writeJSON(w, 404, map[string]any{"error": "步骤不存在"})
		return
	}
	if err != nil {
		writeRecordError(w, err)
		return
	}
	writeJSON(w, 200, updated)
}

// ── 知识库 / 技能包 / 任务 / 通知 ─────────────────────────────────────
func (s *Server) handleListKnowledge(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.cols.knowledge.List())
}

func (s *Server) handleCreateKnowledge(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	rec, err := s.cols.knowledge.Create(d)
	if err != nil {
		writeRecordError(w, err)
		return
	}
	writeJSON(w, 201, rec)
}

func (s *Server) handleKnowledgeSearch(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Q string `json:"q"`
	}
	_ = readJSON(r, &d)
	hits := []any{}
	q := strings.ToLower(d.Q)
	for _, k := range s.cols.knowledge.List() {
		hay := fmt.Sprintf("%v %v %v", k["title"], k["content"], k["tags"])
		if strings.Contains(strings.ToLower(hay), q) {
			hits = append(hits, k)
		}
	}
	writeJSON(w, 200, map[string]any{"items": hits, "total": len(hits)})
}

func (s *Server) handleListSkills(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.cols.skills.List())
}

func (s *Server) handleCreateSkill(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	rec, err := s.cols.skills.Create(d)
	if err != nil {
		writeRecordError(w, err)
		return
	}
	writeJSON(w, 201, rec)
}

func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.cols.tasks.List())
}

func (s *Server) handleCreateTask(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	rec, err := s.cols.tasks.Create(d)
	if err != nil {
		writeRecordError(w, err)
		return
	}
	writeJSON(w, 201, rec)
}

func (s *Server) handleListNotifications(w http.ResponseWriter, r *http.Request) {
	items := s.cols.notifications.List()
	if len(items) > 50 {
		items = items[len(items)-50:]
	}
	writeJSON(w, 200, items)
}

func (s *Server) handleSendNotification(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	n := records.Record{
		"type":  orStr(d["type"], "info"),
		"title": orStr(d["title"], ""), "message": orStr(d["message"], ""),
		"channel": orStr(d["channel"], "system"),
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
	rec, err := s.cols.notifications.Create(n)
	if err != nil {
		writeRecordError(w, err)
		return
	}
	writeJSON(w, 200, rec)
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
