package httpapi

import (
	"fmt"
	"net/http"
)

// ── 机器人 / 审批 ───────────────────────────────────────────────────
func (s *Server) registerBots(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/bots/types", s.handleBotsTypes)
	mux.HandleFunc("GET /api/bots/channels", s.handleListBots)
	mux.HandleFunc("POST /api/bots/channels", s.handleCreateBot)
	mux.HandleFunc("PUT /api/bots/channels/{cid}", s.handleBotOps)
	mux.HandleFunc("DELETE /api/bots/channels/{cid}", s.handleBotOps)
	mux.HandleFunc("POST /api/bots/channels/{cid}/test", s.handleBotTest)
	mux.HandleFunc("POST /api/bots/send", s.handleBotSend)
}

func (s *Server) handleBotsTypes(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, []map[string]string{
		{"id": "dingtalk", "name": "钉钉"},
		{"id": "feishu", "name": "飞书"},
		{"id": "wechat", "name": "企业微信"},
		{"id": "slack", "name": "Slack"},
		{"id": "telegram", "name": "Telegram"},
		{"id": "webhook", "name": "通用 Webhook"},
	})
}

func (s *Server) handleListBots(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.bots.list())
}

func (s *Server) handleCreateBot(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	cid := genID()
	d["id"] = cid
	d["enabled"] = true
	d["created_at"] = nowISO()
	s.bots.put(cid, d)
	s.Audit("bot_create", fmt.Sprintf("创建机器人通道 %v（%v）", d["name"], d["type"]))
	s.Persist()
	writeJSON(w, 201, d)
}

func (s *Server) handleBotOps(w http.ResponseWriter, r *http.Request) {
	cid := pathValue(r, "cid")
	var c map[string]any
	if !s.bots.get(cid, &c) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	switch r.Method {
	case http.MethodPut:
		var d map[string]any
		_ = readJSON(r, &d)
		for k, v := range d {
			c[k] = v
		}
		s.bots.put(cid, c)
		s.Persist()
		writeJSON(w, 200, c)
	case http.MethodDelete:
		s.bots.del(cid)
		s.Persist()
		writeJSON(w, 200, map[string]any{"deleted": cid})
	}
}

func (s *Server) handleBotTest(w http.ResponseWriter, r *http.Request) {
	cid := pathValue(r, "cid")
	var c map[string]any
	if !s.bots.get(cid, &c) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	hook := orStr(c["webhook"], "")
	if err := validateWebhookURL(hook); err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	code, body := httpPostJSON(hook, mustRaw(map[string]any{
		"msgtype": "text", "text": map[string]any{"content": "【LinkSec】通道测试消息"}}), 8)
	s.Audit("bot_test", fmt.Sprintf("机器人通道 %s 测试：HTTP %d", cid, code))
	writeJSON(w, 200, map[string]any{"ok": code >= 200 && code < 300, "http_status": code, "response": truncStr(body, 200)})
}

func (s *Server) handleBotSend(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	cid := orStr(d["channel_id"], "")
	var c map[string]any
	if cid != "" && !s.bots.get(cid, &c) {
		writeJSON(w, 404, map[string]any{"error": "通道不存在"})
		return
	}
	hook := orStr(d["webhook"], "")
	if hook == "" {
		hook = orStr(c["webhook"], "")
	}
	if err := validateWebhookURL(hook); err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	code, body := httpPostJSON(hook, mustRaw(map[string]any{
		"msgtype": "text", "text": map[string]any{"content": fmt.Sprintf("%v\n%v", d["title"], d["message"])}}), 8)
	s.Audit("bot_send", fmt.Sprintf("机器人发送：%v → HTTP %d", d["title"], code))
	writeJSON(w, 200, map[string]any{"ok": code >= 200 && code < 300, "http_status": code, "response": truncStr(body, 200)})
}

// ── 审批中心 ───────────────────────────────────────────────────────
func (s *Server) registerApprovals(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/approvals", s.handleListApprovals)
	mux.HandleFunc("GET /api/approvals/{aid}", s.handleGetApproval)
	mux.HandleFunc("POST /api/approvals/{aid}/approve", s.handleApprovalApprove)
	mux.HandleFunc("POST /api/approvals/{aid}/deny", s.handleApprovalDeny)
}

func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.approvals.list())
}

func (s *Server) handleGetApproval(w http.ResponseWriter, r *http.Request) {
	aid := pathValue(r, "aid")
	var a map[string]any
	if !s.approvals.get(aid, &a) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	writeJSON(w, 200, a)
}

// handleApprovalApprove M1-1：审批通过 → 治理模块直接执行领域函数（去 HTTP 回环）。
func (s *Server) handleApprovalApprove(w http.ResponseWriter, r *http.Request) {
	aid := pathValue(r, "aid")
	u := currentUser(r)
	if u == nil {
		writeJSON(w, 401, map[string]any{"error": "未登录"})
		return
	}
	if err := s.gov.Approve(aid, u); err != nil {
		writeJSON(w, 403, map[string]any{"error": err.Error()})
		return
	}
	// 批准后立即以治理模块直连执行（exec_key 一次性、执行后清空）
	if _, err := s.gov.Execute(r.Context(), aid, u, ""); err != nil {
		writeJSON(w, 500, map[string]any{"error": "执行失败：" + err.Error()})
		return
	}
	a, _ := s.gov.Approval(aid)
	s.Audit("approval_approve", "审批单 "+aid+" 已通过并执行："+fmt.Sprint(a["status"]))
	s.Persist()
	writeJSON(w, 200, a)
}

// handleApprovalDeny M1-1：驳回走治理模块（admin-only + 职责分离）。
func (s *Server) handleApprovalDeny(w http.ResponseWriter, r *http.Request) {
	aid := pathValue(r, "aid")
	u := currentUser(r)
	if u == nil {
		writeJSON(w, 401, map[string]any{"error": "未登录"})
		return
	}
	if err := s.gov.Deny(aid, u); err != nil {
		writeJSON(w, 403, map[string]any{"error": err.Error()})
		return
	}
	a, _ := s.gov.Approval(aid)
	s.Audit("approval_deny", "审批单 "+aid+" 已驳回")
	s.Persist()
	writeJSON(w, 200, a)
}
