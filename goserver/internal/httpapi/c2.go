package httpapi

import (
	"net/http"

	"linksec/goserver/internal/gov"
	"linksec/goserver/internal/records"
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
	webshellOps := recordOps(s.cols.webshells, "wid")
	r.Route("GET /api/webshells/{wid}", "webshell.read", webshellOps)
	r.Route("PUT /api/webshells/{wid}", "webshell.update", webshellOps)
	r.Route("DELETE /api/webshells/{wid}", "webshell.delete", webshellOps)
	r.Route("POST /api/webshells/{wid}/exec", "webshell.exec", s.governed("webshell.exec"))
	r.Route("POST /api/terminal/exec", "terminal.exec", s.governed("terminal.exec"))
	r.Route("POST /api/terminal/stream", "terminal.stream", s.governed("terminal.stream"))
}

func (s *Server) handleListC2(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.cols.c2.List())
}

func (s *Server) handleRegisterC2(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	rec, err := s.cols.c2.Create(records.Record{
		"host": d["host"], "os": d["os"], "arch": d["arch"], "user": d["user"],
		"pid": d["pid"], "ip": requestIP(r), "tags": d["tags"],
	})
	if err != nil {
		writeRecordError(w, err)
		return
	}
	writeJSON(w, 201, rec)
}

func (s *Server) handleC2Commands(w http.ResponseWriter, r *http.Request) {
	rec, err := s.cols.c2.Get(pathValue(r, "sid"))
	if err != nil {
		writeRecordError(w, err)
		return
	}
	writeJSON(w, 200, rec["commands"])
}

func (s *Server) handleListWebshells(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.cols.webshells.List())
}

func (s *Server) handleAddWebshell(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	_ = readJSON(r, &d)
	rec, err := s.cols.webshells.Create(records.Record{"url": d["url"], "type": d["type"]})
	if err != nil {
		writeRecordError(w, err)
		return
	}
	writeJSON(w, 201, rec)
}
