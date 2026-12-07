package httpapi

import (
	"fmt"
	"net/http"

	"linksec/goserver/internal/gov"
)

// registerC2 注册 C2 / WebShell / 终端路由。
//
// 受治理路由用 Route 绑定动作 ID：能力开关、权限、危险命令与审批全部由
// 治理模块裁决；未受治理路由走 HandleFunc（RBAC 鉴权门 + ServeMux）。
func (s *Server) registerC2(r *gov.Router) {
	r.Route("GET /api/c2/sessions", "c2.session.list", s.handleListC2)
	r.Route("POST /api/c2/sessions", "c2.session.register", s.handleRegisterC2)
	r.Route("POST /api/c2/sessions/{sid}/command", "c2.command", s.governed("c2.command"))
	r.Route("GET /api/c2/sessions/{sid}/commands", "c2.command.list", s.handleC2Commands)
	r.Route("POST /api/c2/payload", "c2.payload", s.governed("c2.payload"))
	r.Route("GET /api/webshells", "webshell.list", s.handleListWebshells)
	r.Route("POST /api/webshells", "webshell.add", s.handleAddWebshell)
	r.Route("GET /api/webshells/{wid}", "webshell.read", s.handleWebshellOps)
	r.Route("PUT /api/webshells/{wid}", "webshell.update", s.handleWebshellOps)
	r.Route("DELETE /api/webshells/{wid}", "webshell.delete", s.handleWebshellOps)
	r.Route("POST /api/webshells/{wid}/exec", "webshell.exec", s.governed("webshell.exec"))
	r.Route("POST /api/terminal/exec", "terminal.exec", s.governed("terminal.exec"))
	r.Route("POST /api/terminal/stream", "terminal.stream", s.governed("terminal.stream"))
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

func (s *Server) handleC2Commands(w http.ResponseWriter, r *http.Request) {
	sid := pathValue(r, "sid")
	var rec map[string]any
	if !s.c2.get(sid, &rec) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	writeJSON(w, 200, rec["commands"])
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
