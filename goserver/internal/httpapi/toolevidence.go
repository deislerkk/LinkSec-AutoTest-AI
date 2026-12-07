package httpapi

// 工具证据：每次调用（含被门控拒绝）写一条独立记录，
// 经 /api/tools/evidence 查询，不再寄生在攻击链里。
import (
	"fmt"
	"net/http"

	"linksec/goserver/internal/tools"
)

// maxToolEvidence 是工具证据的保留条数：证据按记录写穿，超过上限后
// 删除最旧的记录，避免长跑智能体把状态目录撑大。
const maxToolEvidence = 500

// toolRecorder 把调用证据写成独立记录（unit=tool_evidence），
// 不再寄生在攻击链的固定 id 容器里。
type toolRecorder struct{ s *Server }

func (r toolRecorder) ToolCalled(ev tools.Evidence) {
	r.s.toolEvidence.Put(ev.ID, ev)
	if r.s.toolEvidence.Len() > maxToolEvidence {
		keys := r.s.toolEvidence.Keys()
		for _, k := range keys[:len(keys)-maxToolEvidence] {
			r.s.toolEvidence.Delete(k)
		}
	}
	if ev.Gated {
		r.s.Audit("tool_call_gated", fmt.Sprintf("%s（%s）：%s", ev.Name, ev.Source, ev.GateReason))
		return
	}
	r.s.Audit("tool_call", fmt.Sprintf("%s（%s）", ev.Name, ev.Source))
}

// handleToolEvidence GET /api/tools/evidence：独立查询工具证据。
func (s *Server) handleToolEvidence(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := atoiDefault(q.Get("limit"), 100)
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	conv, tool, gated := q.Get("conversation_id"), q.Get("tool"), q.Get("gated")
	keys := s.toolEvidence.Keys()
	out := []any{}
	matched := 0
	for i := len(keys) - 1; i >= 0; i-- {
		var ev tools.Evidence
		if !s.toolEvidence.Get(keys[i], &ev) {
			continue
		}
		if conv != "" && ev.ConversationID != conv {
			continue
		}
		if tool != "" && ev.Name != tool {
			continue
		}
		if gated != "" && fmt.Sprint(ev.Gated) != gated {
			continue
		}
		matched++
		if len(out) < limit {
			out = append(out, ev)
		}
	}
	writeJSON(w, 200, map[string]any{"data": out, "total": matched})
}
