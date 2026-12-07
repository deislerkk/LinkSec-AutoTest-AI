package httpapi

import (
	"errors"
	"fmt"
	"net/http"

	"linksec/goserver/internal/gov"
	"linksec/goserver/internal/records"
)

// ── 机器人 / 审批 ───────────────────────────────────────────────────
func (s *Server) registerBots(r *gov.Router) {
	r.HandleFunc("GET /api/bots/types", s.handleBotsTypes)
	r.HandleFunc("GET /api/bots/channels", s.handleListBots)
	r.HandleFunc("POST /api/bots/channels", s.handleCreateBot)
	botOps := recordOps(s.cols.bots, "cid")
	r.HandleFunc("PUT /api/bots/channels/{cid}", botOps)
	r.HandleFunc("DELETE /api/bots/channels/{cid}", botOps)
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
	writeJSON(w, 200, s.cols.bots.List())
}

func (s *Server) handleCreateBot(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	rec, err := s.cols.bots.Create(d)
	if err != nil {
		writeRecordError(w, err)
		return
	}
	writeJSON(w, 201, rec)
}

func (s *Server) handleBotTest(w http.ResponseWriter, r *http.Request) {
	cid := pathValue(r, "cid")
	c, err := s.cols.bots.Get(cid)
	if err != nil {
		writeRecordError(w, err)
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
	var c records.Record
	if cid != "" {
		var err error
		c, err = s.cols.bots.Get(cid)
		if err != nil {
			writeJSON(w, 404, map[string]any{"error": "通道不存在"})
			return
		}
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

// 审批状态机的领域错误：同一张单只能迁移一次。
var (
	errApprovalOwn     = errors.New("不能审批自己提交的申请（职责分离）")
	errApprovalHandled = errors.New("审批单已处理")
)

func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.cols.approvals.List())
}

func (s *Server) handleGetApproval(w http.ResponseWriter, r *http.Request) {
	rec, err := s.cols.approvals.Get(pathValue(r, "aid"))
	if err != nil {
		writeRecordError(w, err)
		return
	}
	writeJSON(w, 200, rec)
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

	// pending → executing 的迁移在记录集合锁内完成：并发审批同一张单
	// 只会有一次迁移成功，不会重复执行。
	a, err := s.cols.approvals.Mutate(aid, func(rec records.Record) error {
		if orStr(rec["requester"], "") == u.Username {
			return errApprovalOwn
		}
		if rec["status"] != "pending" {
			return errApprovalHandled
		}
		rec["status"] = "executing"
		rec["decided_by"] = u.Username
		rec["decided_at"] = nowISO()
		return nil
	})
	switch {
	case errors.Is(err, errApprovalOwn):
		writeJSON(w, 403, map[string]any{"error": err.Error()})
		return
	case errors.Is(err, errApprovalHandled):
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	case err != nil:
		writeRecordError(w, err)
		return
	}

	// 治理执行：直接调用领域执行器（不构造 HTTP 请求、不回环、不信任客户端头）。
	// 执行前用同一个 Decide 复核权限 / 能力开关 / 危险命令。
	code, label, result := s.executeApproved(r.Context(), a, u)

	a, err = s.cols.approvals.Mutate(aid, func(rec records.Record) error {
		rec["http_status"] = code
		if label == "executed" {
			rec["status"] = "executed"
			rec["result"] = "executed"
			if result != nil {
				rec["exec_result"] = result
			}
			return nil
		}
		rec["status"] = "failed"
		rec["result"] = label
		return nil
	})
	if err != nil {
		writeRecordError(w, err)
		return
	}

	s.Audit("approval_approve", "审批单 "+aid+" 已通过（执行："+fmt.Sprint(a["status"])+"）")
	s.Audit("approval_exec", "审批单 "+aid+" 执行结果："+label)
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
	a, err := s.cols.approvals.Mutate(aid, func(rec records.Record) error {
		if rec["status"] != "pending" {
			return errApprovalHandled
		}
		rec["status"] = "denied"
		rec["decided_by"] = u.Username
		rec["result"] = "denied"
		rec["decided_at"] = nowISO()
		return nil
	})
	if errors.Is(err, errApprovalHandled) {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	if err != nil {
		writeRecordError(w, err)
		return
	}
	s.Audit("approval_deny", "审批单 "+aid+" 已驳回")
	writeJSON(w, 200, a)
}
