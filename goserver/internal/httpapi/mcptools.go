package httpapi

// v4.3.0（M2）：agent 工具目录与统一调用入口。
// GET  /api/tools          目录快照（内部工具 + 外部 MCP 工具，schema 唯一来源）
// POST /api/tools/call     唯一执行入口（内部与外部都经 tools.Invoker）
// GET  /api/tools/evidence 工具证据独立查询（unit=tool_evidence，不再寄生攻击链）
import (
	"encoding/json"
	"errors"
	"net/http"

	"linksec/goserver/internal/tools"
)

// handleListAgentTools GET /api/tools：内部 + 外部工具合并清单。
func (s *Server) handleListAgentTools(w http.ResponseWriter, r *http.Request) {
	internal := s.toolCatalog.Internal()
	external := s.toolCatalog.External()
	writeJSON(w, 200, map[string]any{
		"internal": internal, "external": external,
		"total": len(internal) + len(external),
	})
}

// handleToolsCall POST /api/tools/call：统一执行入口。
// 目录里承诺的工具都能调：内部工具走领域实现，外部工具经 MCP 适配器；
// 白名单（agent）、预算、超时、参数上限、结果截断与证据由调用器统一施加。
func (s *Server) handleToolsCall(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Name           string          `json:"name"`
		Args           json.RawMessage `json:"args"`
		ConversationID string          `json:"conversation_id"`
	}
	if err := readJSON(r, &d); err != nil {
		writeJSON(w, 400, map[string]any{"error": "参数错误"})
		return
	}
	if d.Name == "" {
		writeJSON(w, 400, map[string]any{"error": "工具名（name）不能为空"})
		return
	}
	res, err := s.toolInvoker.Call(r.Context(), tools.Request{
		Name: d.Name, Args: d.Args,
		Actor: userOr(currentUser(r)), ConversationID: d.ConversationID,
	})
	switch {
	case errors.Is(err, tools.ErrUnknownTool), errors.Is(err, tools.ErrBadArgs):
		writeJSON(w, 400, map[string]any{"error": res.Meta.GateReason, "meta": res.Meta})
	case err != nil && !res.Meta.Gated:
		writeJSON(w, 502, map[string]any{"error": err.Error(), "meta": res.Meta})
	default:
		// 门控拒绝返回 200 + meta.gated（调用未执行，原因在 meta.gate_reason）。
		writeJSON(w, 200, res)
	}
}
