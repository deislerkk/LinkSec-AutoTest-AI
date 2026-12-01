package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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

func (s *Server) handleApprovalApprove(w http.ResponseWriter, r *http.Request) {
	aid := pathValue(r, "aid")
	var a map[string]any
	if !s.approvals.get(aid, &a) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	u := currentUser(r)
	if u == nil {
		writeJSON(w, 401, map[string]any{"error": "未登录"})
		return
	}
	// v4.2.0（F3/F9）：审批人角色门控（仅管理员）+ 职责分离（不能自批）
	if u.Role != "admin" {
		writeJSON(w, 403, map[string]any{"error": "仅管理员可审批高危操作（角色门控）"})
		return
	}
	if orStr(a["requester"], "") == u.Username {
		writeJSON(w, 403, map[string]any{"error": "不能审批自己提交的申请（职责分离）"})
		return
	}
	if a["status"] != "pending" {
		writeJSON(w, 400, map[string]any{"error": "审批单已处理"})
		return
	}
	a["status"] = "approved"
	a["decided_by"] = u.Username
	a["decided_at"] = nowISO()

	// v4.2.0（F8）：审批通过后回放执行（一次性 exec_key 窗口，以审批人身份重放原始请求）
	execKey := genID() + genID()
	a["exec_key"] = execKey
	a["status"] = "executing"
	s.approvals.put(aid, a)

	method := orStr(a["method"], "POST")
	target := orStr(a["path"], "")
	body, _ := a["json_body"].(json.RawMessage)
	if len(body) == 0 {
		body = json.RawMessage("{}")
	}
	query := ""
	if qs := orStr(a["query_string"], ""); qs != "" {
		query = "?" + qs
	}
	req := httptest.NewRequest(method, target+query, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Approval-Exec", execKey)
	// 以审批人身份回放：转发审批人的 Bearer token
	req.Header.Set("Authorization", "Bearer "+bearerToken(r))
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)

	if rec.Code < 400 {
		a["status"] = "executed"
		a["result"] = "executed"
		a["http_status"] = rec.Code
	} else {
		a["status"] = "failed"
		a["result"] = "failed"
		a["http_status"] = rec.Code
	}
	a["exec_key"] = nil
	s.approvals.put(aid, a)
	s.Audit("approval_approve", "审批单 "+aid+" 已通过并回放执行："+fmt.Sprint(a["status"]))
	s.Persist()
	writeJSON(w, 200, a)
}

func (s *Server) handleApprovalDeny(w http.ResponseWriter, r *http.Request) {
	aid := pathValue(r, "aid")
	var a map[string]any
	if !s.approvals.get(aid, &a) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	u := currentUser(r)
	if u == nil {
		writeJSON(w, 401, map[string]any{"error": "未登录"})
		return
	}
	// v4.2.0（F3）：驳回同样限管理员
	if u.Role != "admin" {
		writeJSON(w, 403, map[string]any{"error": "仅管理员可处理高危操作审批（角色门控）"})
		return
	}
	if a["status"] != "pending" {
		writeJSON(w, 400, map[string]any{"error": "审批单已处理"})
		return
	}
	a["status"] = "denied"
	a["decided_by"] = u.Username
	a["result"] = "denied"
	a["decided_at"] = nowISO()
	s.approvals.put(aid, a)
	s.Audit("approval_deny", "审批单 "+aid+" 已驳回")
	s.Persist()
	writeJSON(w, 200, a)
}
