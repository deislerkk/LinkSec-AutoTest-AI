package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"time"

	"linksec/goserver/internal/model"
	"linksec/goserver/internal/rbac"
	"linksec/goserver/internal/scanner"
)

// ── 健康检查 / 认证 ─────────────────────────────────────────────────
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"status": "online", "version": "4.3.0",
		"platform": "LinkSec·AutoTest AI (Go)", "timestamp": time.Now().Format("2006-01-02T15:04:05"),
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &d); err != nil {
		writeJSON(w, 400, map[string]any{"error": "参数错误"})
		return
	}
	token, u, err := s.rbac.Login(d.Username, d.Password)
	if err != nil {
		writeJSON(w, 401, map[string]any{"error": err.Error()})
		return
	}
	s.Audit("auth_login", "用户 "+u.Username+" 登录")
	writeJSON(w, 200, map[string]any{
		"token": token, "must_change_password": u.MustChangePwd,
		"user": map[string]any{"id": u.ID, "name": u.Name, "role": u.Role, "username": u.Username},
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if tok := bearerToken(r); tok != "" {
		s.rbac.Revoke(tok)
	}
	s.Audit("auth_logout", "用户登出")
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	u := rbac.CurrentUser(r)
	var d struct {
		Old string `json:"old_password"`
		New string `json:"new_password"`
	}
	if err := readJSON(r, &d); err != nil || u == nil {
		writeJSON(w, 400, map[string]any{"error": "参数错误"})
		return
	}
	if err := s.rbac.ChangePassword(u.Username, d.Old, d.New); err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	s.Audit("auth_password", "用户 "+u.Username+" 修改密码（旧令牌已吊销）")
	writeJSON(w, 200, map[string]any{"ok": true})
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && h[:7] == "Bearer " {
		return h[7:]
	}
	return r.URL.Query().Get("token")
}

// ── 用户 / 角色 ─────────────────────────────────────────────────────
func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	out := make([]map[string]any, 0, len(s.rbac.Users))
	for _, u := range s.rbac.Users {
		out = append(out, model.PublicUser(u))
	}
	sort.Slice(out, func(i, j int) bool { return fmt.Sprint(out[i]["username"]) < fmt.Sprint(out[j]["username"]) })
	writeJSON(w, 200, out)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
		Name     string `json:"name"`
	}
	if err := readJSON(r, &d); err != nil {
		writeJSON(w, 400, map[string]any{"error": "参数错误"})
		return
	}
	u, err := s.rbac.CreateUser(d.Username, d.Password, d.Role, d.Name)
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	s.Audit("user_create", "创建用户 "+u.Username+"（"+u.Role+"）")
	writeJSON(w, 201, model.PublicUser(u))
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Name     *string `json:"name"`
		Role     *string `json:"role"`
		Status   *string `json:"status"`
		Password *string `json:"password"`
	}
	if err := readJSON(r, &d); err != nil {
		writeJSON(w, 400, map[string]any{"error": "参数错误"})
		return
	}
	username := pathValue(r, "username")
	u, err := s.rbac.UpdateUser(username, d.Name, d.Role, d.Status, d.Password)
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	s.Audit("user_update", "更新用户 "+username)
	writeJSON(w, 200, model.PublicUser(u))
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	by := ""
	if cu := rbac.CurrentUser(r); cu != nil {
		by = cu.Username
	}
	if err := s.rbac.DeleteUser(pathValue(r, "username"), by); err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	s.Audit("user_delete", "删除用户 "+pathValue(r, "username"))
	writeJSON(w, 200, map[string]any{"deleted": pathValue(r, "username")})
}

func (s *Server) handleListRoles(w http.ResponseWriter, r *http.Request) {
	out := make([]any, 0, len(s.rbac.Roles))
	for _, rl := range s.rbac.Roles {
		out = append(out, rl)
	}
	sort.Slice(out, func(i, j int) bool {
		return fmt.Sprint(out[i].(*model.Role).ID) < fmt.Sprint(out[j].(*model.Role).ID)
	})
	writeJSON(w, 200, out)
}

func (s *Server) handleRolesCatalog(w http.ResponseWriter, r *http.Request) {
	items := make([]map[string]string, 0, len(rbac.PermCatalog))
	for k, v := range rbac.PermCatalog {
		items = append(items, map[string]string{"id": k, "name": v})
	}
	sort.Slice(items, func(i, j int) bool { return items[i]["id"] < items[j]["id"] })
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) handleCreateRole(w http.ResponseWriter, r *http.Request) {
	var d struct {
		ID    string   `json:"id"`
		Name  string   `json:"name"`
		Perms []string `json:"perms"`
	}
	if err := readJSON(r, &d); err != nil {
		writeJSON(w, 400, map[string]any{"error": "参数错误"})
		return
	}
	rl, err := s.rbac.CreateRole(d.ID, d.Name, d.Perms)
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	s.Audit("role_create", "创建角色 "+rl.ID+"（"+rl.Name+"）")
	writeJSON(w, 201, rl)
}

func (s *Server) handleUpdateRole(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Name  *string  `json:"name"`
		Perms []string `json:"perms"`
	}
	if err := readJSON(r, &d); err != nil {
		writeJSON(w, 400, map[string]any{"error": "参数错误"})
		return
	}
	rl, err := s.rbac.UpdateRole(pathValue(r, "rid"), d.Name, d.Perms)
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	s.Audit("role_update", "更新角色 "+rl.ID)
	writeJSON(w, 200, rl)
}

func (s *Server) handleDeleteRole(w http.ResponseWriter, r *http.Request) {
	if err := s.rbac.DeleteRole(pathValue(r, "rid")); err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	s.Audit("role_delete", "删除角色 "+pathValue(r, "rid"))
	writeJSON(w, 200, map[string]any{"deleted": pathValue(r, "rid")})
}

// ── 设置 ───────────────────────────────────────────────────────────
func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]any{}
	for k, v := range s.settings {
		out[k] = v
	}
	writeJSON(w, 200, out)
}

func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	var d map[string]any
	if err := readJSON(r, &d); err != nil {
		writeJSON(w, 400, map[string]any{"error": "参数错误"})
		return
	}
	s.mu.Lock()
	for k, v := range d {
		s.settings[k] = v
	}
	snapshot := model.Settings{}
	for k, v := range s.settings {
		snapshot[k] = v
	}
	s.mu.Unlock()
	s.settingsUnit.Put("items", snapshot)
	s.Audit("settings_update", "系统设置已保存")
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ── 扫描 / 漏洞 / 总览 ───────────────────────────────────────────────
func (s *Server) handleListScans(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.engine.Snapshots())
}

func (s *Server) handleCreateScan(w http.ResponseWriter, r *http.Request) {
	var d struct {
		Target  string `json:"target"`
		Profile string `json:"profile"`
	}
	if err := readJSON(r, &d); err != nil {
		writeJSON(w, 400, map[string]any{"error": "参数错误"})
		return
	}
	if d.Target == "" {
		writeJSON(w, 400, map[string]any{"error": "目标不能为空"})
		return
	}
	if d.Profile == "" {
		d.Profile = "full_pentest"
	}
	run := s.engine.Start(scanner.Request{Target: d.Target, Profile: d.Profile})
	go func() {
		// 请求已返回，扫描生命周期独立于 handler 的 ctx。
		run.Wait(context.Background())
		// v4.2.0：扫描完成后基于真实证据自动构建攻击链
		if chain, err := s.buildChainFromScan(run.ID); err == nil {
			s.Audit("chain_auto_build", "扫描 "+run.ID+" 自动构建攻击链 "+fmt.Sprint(chain["id"]))
		}
	}()
	s.Audit("scan_create", "创建扫描任务 "+run.ID+"，目标 "+d.Target)
	writeJSON(w, 201, map[string]any{"scan_id": run.ID, "status": "started", "target": d.Target})
}

func (s *Server) handleGetScan(w http.ResponseWriter, r *http.Request) {
	sc, ok := s.engine.Snapshot(pathValue(r, "sid"))
	if !ok {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	writeJSON(w, 200, sc)
}

func (s *Server) handleStopScan(w http.ResponseWriter, r *http.Request) {
	if !s.engine.Stop(pathValue(r, "sid")) {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	s.Audit("scan_stop", "中止扫描 "+pathValue(r, "sid"))
	writeJSON(w, 200, map[string]any{"ok": true})
}

// handleScanStream v4.2.0（F10）：SSE 实时日志流（对齐 Python /api/scans/{sid}/stream）。
func (s *Server) handleScanStream(w http.ResponseWriter, r *http.Request) {
	sid := pathValue(r, "sid")
	fl, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, 500, map[string]any{"error": "当前环境不支持 SSE"})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	last := -1
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			sc, ok := s.engine.Snapshot(sid)
			if !ok {
				fmt.Fprintf(w, "event: error\ndata: {\"error\":\"不存在\"}\n\n")
				fl.Flush()
				return
			}
			logs := sc.Logs
			for i := last + 1; i < len(logs); i++ {
				data, _ := json.Marshal(logs[i])
				fmt.Fprintf(w, "data: %s\n\n", data)
			}
			if len(logs) > 0 {
				last = len(logs) - 1
			}
			if sc.Status != "running" && sc.Status != "pending" {
				fmt.Fprintf(w, "event: done\ndata: {\"status\":%q}\n\n", sc.Status)
				fl.Flush()
				return
			}
			fl.Flush()
		}
	}
}

func (s *Server) handleListVulns(w http.ResponseWriter, r *http.Request) {
	vulns := s.engine.Vulns()
	out := make([]any, 0, len(vulns))
	for _, v := range vulns {
		out = append(out, v)
	}
	writeJSON(w, 200, map[string]any{"data": out, "total": len(out)})
}

// handleGetVuln v4.2.0（F10）：单条漏洞 GET（对齐 Python /api/vulnerabilities/{vid}）。
func (s *Server) handleGetVuln(w http.ResponseWriter, r *http.Request) {
	v, ok := s.engine.Vuln(pathValue(r, "vid"))
	if !ok {
		writeJSON(w, 404, map[string]any{"error": "不存在"})
		return
	}
	writeJSON(w, 200, v)
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	vulns := s.engine.Vulns()
	bySev := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}
	running := 0
	for _, v := range vulns {
		bySev[v.Severity]++
	}
	scans := s.engine.Snapshots()
	for _, sc := range scans {
		if sc.Status == "running" {
			running++
		}
	}
	writeJSON(w, 200, map[string]any{
		"by_severity": bySev, "total_vulns": len(vulns),
		"total_scans": len(scans), "running_scans": running,
		"tools_available": len(s.engine.Tools().Snapshot()),
	})
}
