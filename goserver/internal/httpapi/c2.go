package httpapi

import (
	"fmt"
	"net/http"

	"linksec/goserver/internal/rbac"
)

// registerC2 高危能力路由（M1-1：converge/approvalMW 装饰器链收敛为单一 guard 决策点）。
func (s *Server) registerC2(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/c2/sessions", s.guard("c2_sessions", s.handleListC2))
	mux.HandleFunc("POST /api/c2/sessions", s.guard("c2_sessions", s.handleRegisterC2))
	mux.HandleFunc("POST /api/c2/sessions/{sid}/command", s.guard("c2_command", s.handleC2Command))
	mux.HandleFunc("GET /api/c2/sessions/{sid}/commands", s.guard("c2_sessions", s.handleC2Commands))
	mux.HandleFunc("POST /api/c2/payload", s.guard("c2_payload", s.handleC2Payload))
	mux.HandleFunc("GET /api/webshells", s.guard("webshell_list", s.handleListWebshells))
	mux.HandleFunc("POST /api/webshells", s.guard("webshell_list", s.handleAddWebshell))
	mux.HandleFunc("GET /api/webshells/{wid}", s.guard("webshell_list", s.handleWebshellOps))
	mux.HandleFunc("PUT /api/webshells/{wid}", s.guard("webshell_enabled", s.handleWebshellOps))
	mux.HandleFunc("DELETE /api/webshells/{wid}", s.guard("webshell_enabled", s.handleWebshellOps))
	mux.HandleFunc("POST /api/webshells/{wid}/exec", s.guard("webshell_exec", s.handleWebshellExec))
	mux.HandleFunc("POST /api/terminal/exec", s.guard("terminal_exec", s.handleTerminalExec))
	mux.HandleFunc("POST /api/terminal/stream", s.guard("terminal_stream", s.handleTerminalStream))
}

func (s *Server) handleListC2(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.c2.list())
}

func (s *Server) handleRegisterC2(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	sid := genID()
	rec := map[string]any{
		"id": sid, "host": orStr(d["host"], "unknown"), "os": orStr(d["os"], "Linux"),
		"arch": orStr(d["arch"], "x64"), "user": orStr(d["user"], ""),
		"pid": d["pid"], "ip": requestIP(r), "alive": true,
		"last_seen": nowISO(), "registered_at": nowISO(), "commands": []any{}, "tags": d["tags"],
	}
	s.c2.put(sid, rec)
	s.Audit("c2_beacon", fmt.Sprintf("新 Beacon 上线：%v @ %s", d["host"], requestIP(r)))
	s.Persist()
	writeJSON(w, 201, rec)
}

// handleC2Command M1-1：领域逻辑在 governance.ExecFn（execC2Command），handler 仅转发。
func (s *Server) handleC2Command(w http.ResponseWriter, r *http.Request) {
	s.runGuarded(w, r, "c2_command")
}

func (s *Server) handleC2Commands(w http.ResponseWriter, r *http.Request) {
	sid := pathValue(r, "sid")
	var rec map[string]any
	if !s.c2.get(sid, &rec) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	writeJSON(w, 200, rec["commands"])
}

// handleC2Payload M1-1：领域逻辑在 governance.ExecFn（execC2Payload）。
func (s *Server) handleC2Payload(w http.ResponseWriter, r *http.Request) {
	s.runGuarded(w, r, "c2_payload")
}

func (s *Server) handleListWebshells(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.webshells.list())
}

func (s *Server) handleAddWebshell(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	wid := genID()
	rec := map[string]any{
		"id": wid, "url": orStr(d["url"], ""), "type": orStr(d["type"], "JSP"),
		"status": "active", "created_at": nowISO(),
	}
	s.webshells.put(wid, rec)
	s.Audit("webshell_add", "登记 WebShell "+orStr(d["url"], wid))
	s.Persist()
	writeJSON(w, 201, rec)
}

func (s *Server) handleWebshellOps(w http.ResponseWriter, r *http.Request) {
	wid := pathValue(r, "wid")
	var rec map[string]any
	if !s.webshells.get(wid, &rec) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, 200, rec)
	case http.MethodPut:
		var d map[string]any
		_ = readJSON(r, &d)
		for k, v := range d {
			rec[k] = v
		}
		s.webshells.put(wid, rec)
		s.Persist()
		writeJSON(w, 200, rec)
	case http.MethodDelete:
		s.webshells.del(wid)
		s.Persist()
		writeJSON(w, 200, map[string]any{"deleted": wid})
	}
}

// handleWebshellExec M1-1：领域逻辑在 governance.ExecFn（execWebshellExec）。
func (s *Server) handleWebshellExec(w http.ResponseWriter, r *http.Request) {
	s.runGuarded(w, r, "webshell_exec")
}

// handleTerminalExec M1-1：危险命令拦截与领域执行统一在 governance 决策点。
func (s *Server) handleTerminalExec(w http.ResponseWriter, r *http.Request) {
	s.runGuarded(w, r, "terminal_exec")
}

func (s *Server) handleTerminalStream(w http.ResponseWriter, r *http.Request) {
	s.runGuarded(w, r, "terminal_stream")
}

var _ = rbac.CurrentUser // 保留引用
