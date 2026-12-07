package httpapi

import (
	"fmt"
	"net/http"

	"linksec/goserver/internal/gov"
)

// ── 机器人 / 审批 ───────────────────────────────────────────────────
func (s *Server) registerBots(r *gov.Router) {
	r.HandleFunc("GET /api/bots/types", s.handleBotsTypes)
	r.HandleFunc("GET /api/bots/channels", s.handleListBots)
	r.HandleFunc("POST /api/bots/channels", s.handleCreateBot)
	r.HandleFunc("PUT /api/bots/channels/{cid}", s.handleBotOps)
	r.HandleFunc("DELETE /api/bots/channels/{cid}", s.handleBotOps)
	r.HandleFunc("POST /api/bots/channels/{cid}/test", s.handleBotTest)
	r.HandleFunc("POST /api/bots/send", s.handleBotSend)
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
func (s *Server) registerApprovals(r *gov.Router) {
	r.HandleFunc("GET /api/approvals", s.handleListApprovals)
	r.HandleFunc("GET /api/approvals/{aid}", s.handleGetApproval)
	r.HandleFunc("POST /api/approvals/{aid}/approve", s.handleApprovalApprove)
	r.HandleFunc("POST /api/approvals/{aid}/deny", s.handleApprovalDeny)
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
	u := currentUser(r)
	if u == nil {
		writeJSON(w, 401, map[string]any{"error": "未登录"})
		return
	}
	// v4.2.0（F3）：审批人角色门控（仅管理员）
	if u.Role != "admin" {
		writeJSON(w, 403, map[string]any{"error": "仅管理员可审批高危操作（角色门控）"})
		return
	}

	// 在同一把锁内完成 pending → executing 的状态迁移，避免并发重复执行。
	s.approvalMu.Lock()
	var a map[string]any
	if !s.approvals.get(aid, &a) {
		s.approvalMu.Unlock()
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	if orStr(a["requester"], "") == u.Username {
		s.approvalMu.Unlock()
		writeJSON(w, 403, map[string]any{"error": "不能审批自己提交的申请（职责分离）"})
		return
	}
	if a["status"] != "pending" {
		s.approvalMu.Unlock()
		writeJSON(w, 400, map[string]any{"error": "审批单已处理"})
		return
	}
	a["status"] = "executing"
	a["decided_by"] = u.Username
	a["decided_at"] = nowISO()
	s.approvals.put(aid, a)
	s.approvalMu.Unlock()

	// 治理执行：直接调用领域执行器（不构造 HTTP 请求、不回环、不信任客户端头）。
	// 执行前用同一个 Decide 复核权限 / 能力开关 / 危险命令。
	code, label, result := s.executeApproved(r.Context(), a, u)

	s.approvalMu.Lock()
	a["http_status"] = code
	if label == "executed" {
		a["status"] = "executed"
		a["result"] = "executed"
		if result != nil {
			a["exec_result"] = result
		}
	} else {
		a["status"] = "failed"
		a["result"] = label
	}
	s.approvals.put(aid, a)
	s.approvalMu.Unlock()

	s.Audit("approval_approve", "审批单 "+aid+" 已通过（执行："+fmt.Sprint(a["status"])+"）")
	s.Audit("approval_exec", "审批单 "+aid+" 执行结果："+label)
	s.Persist()
	writeJSON(w, 200, a)
}

func (s *Server) handleApprovalDeny(w http.ResponseWriter, r *http.Request) {
	aid := pathValue(r, "aid")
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
	s.approvalMu.Lock()
	defer s.approvalMu.Unlock()
	var a map[string]any
	if !s.approvals.get(aid, &a) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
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
