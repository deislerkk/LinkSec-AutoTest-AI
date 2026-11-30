// Package httpapi HTTP 服务：路由装配 + 状态装载/持久化 + 审计中间件。
package httpapi

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"linksec/goserver/internal/config"
	"linksec/goserver/internal/model"
	"linksec/goserver/internal/rbac"
	"linksec/goserver/internal/scanner"
	"linksec/goserver/internal/store"
)

// Server 应用服务器：内存态（与 Python 版结构对应）+ 存储后端写穿。
type Server struct {
	cfg      *config.Config
	store    store.Backend
	rbac     *rbac.Manager
	engine   *scanner.Engine
	settings model.Settings
	audit    []map[string]any
	mu       sync.Mutex
	started  time.Time
}

// New 装配服务器：打开存储 → 装载状态 → 建 RBAC/引擎。
func New(cfg *config.Config) (*Server, error) {
	backend, err := store.Open(cfg)
	if err != nil {
		return nil, err
	}
	units, err := backend.LoadAll()
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg: cfg, store: backend, engine: scanner.NewEngine(),
		settings: model.Settings{}, audit: []map[string]any{},
		started: time.Now(),
	}
	// auth_secret：env 优先，其次持久化单元，最后生成一次
	secret := cfg.TokenSecret
	if v, ok := units["auth_secret"]["v"]; ok {
		_ = json.Unmarshal(v, &secret)
	}
	mgr, err := rbac.New(secret, cfg.TokenTTL)
	if err != nil {
		return nil, err
	}
	if cfg.TokenSecret == "" {
		blob, _ := json.Marshal(mgr.Secret())
		if units["auth_secret"] == nil {
			units["auth_secret"] = map[string]json.RawMessage{}
		}
		units["auth_secret"]["v"] = blob
	}
	s.rbac = mgr

	// 装载单元：users / roles / settings / scans / vulns
	loadUsers(mgr, units["users"])
	loadRoles(mgr, units["roles"])
	loadSettings(s, units["settings"])
	loadScans(s.engine, units["scans"])
	loadVulns(s.engine, units["vulns"])
	if raw, ok := units["audit"]; ok {
		var list []map[string]any
		if json.Unmarshal(raw["items"], &list) == nil {
			s.audit = list
		}
	}

	// 设置默认值（对齐 Python ext_v3 setdefault 语义，直接写真实字典）
	defaults := map[string]any{
		"auth_enabled": true, "approval_mode": false, "approval_admin_bypass": false,
		"ai_mode": "single", "llm_provider": "", "llm_model": "", "llm_api_key": "",
		"llm_base_url": "", "c2_enabled": false, "webshell_enabled": false,
		"terminal_enabled": false, "max_concurrent_scans": float64(3),
		"default_profile": "full_pentest", "timeout_seconds": float64(600),
	}
	for k, v := range defaults {
		if _, ok := s.settings[k]; !ok {
			s.settings[k] = v
		}
	}
	mgr.BindAuth(func() bool {
		b, _ := s.settings["auth_enabled"].(bool)
		return b
	})

	// 重启中断标记（对齐 v3.9 语义）
	for _, sc := range s.engine.AllScans() {
		if sc.Status == "running" || sc.Status == "pending" {
			sc.Status = "interrupted"
			sc.FinishedAt = time.Now().Format("2006-01-02T15:04:05")
		}
	}
	s.saveUnit("scans", scansToRaw(s.engine.SnapshotScans()))
	s.saveUnit("auth_secret", units["auth_secret"])
	log.Printf("[go-server] 已装载 %d 用户 / %d 角色 / %d 扫描 / %d 漏洞（存储：%s）",
		len(mgr.Users), len(mgr.Roles), len(s.engine.AllScans()), len(s.engine.AllVulns()),
		backendName(cfg))
	return s, nil
}

func backendName(cfg *config.Config) string {
	if cfg.PGDSN != "" {
		return "Postgres"
	}
	return "SQLite"
}

// Close 持久化并关闭。
func (s *Server) Close() {
	s.Persist()
	s.store.Close()
}

// Persist 全部状态写穿。
func (s *Server) Persist() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saveUnit("users", usersToRaw(s.rbac.Users))
	s.saveUnit("roles", rolesToRaw(s.rbac.Roles))
	s.saveUnit("settings", map[string]json.RawMessage{
		"items": mustRaw(s.settings),
	})
	s.saveUnit("scans", scansToRaw(s.engine.SnapshotScans()))
	s.saveUnit("vulns", vulnsToRaw(s.engine.SnapshotVulns()))
	s.saveUnit("audit", map[string]json.RawMessage{"items": mustRaw(s.audit)})
}

func (s *Server) saveUnit(name string, entries map[string]json.RawMessage) {
	if entries == nil {
		entries = map[string]json.RawMessage{}
	}
	if err := s.store.Save(name, entries); err != nil {
		log.Printf("[go-server] 持久化 %s 失败: %v", name, err)
	}
}

// Audit 审计留痕。
func (s *Server) Audit(event, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.audit = append([]map[string]any{{
		"id": fmt.Sprintf("%x", time.Now().UnixNano()),
		"event": event, "detail": detail,
		"created_at": time.Now().Format("2006-01-02T15:04:05"),
	}}, s.audit...)
	if len(s.audit) > 500 {
		s.audit = s.audit[:500]
	}
}

// Handler 路由装配。
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleLogout)
	mux.HandleFunc("POST /api/auth/password", s.handleChangePassword)

	mux.HandleFunc("GET /api/users", s.handleListUsers)
	mux.HandleFunc("POST /api/users", s.handleCreateUser)
	mux.HandleFunc("DELETE /api/users/{username}", s.handleDeleteUser)

	mux.HandleFunc("GET /api/roles", s.handleListRoles)
	mux.HandleFunc("GET /api/roles/catalog", s.handleRolesCatalog)
	mux.HandleFunc("POST /api/roles", s.handleCreateRole)
	mux.HandleFunc("PUT /api/roles/{rid}", s.handleUpdateRole)
	mux.HandleFunc("DELETE /api/roles/{rid}", s.handleDeleteRole)

	mux.HandleFunc("GET /api/settings", s.handleGetSettings)
	mux.HandleFunc("PUT /api/settings", s.handlePutSettings)

	mux.HandleFunc("GET /api/scans", s.handleListScans)
	mux.HandleFunc("POST /api/scans", s.handleCreateScan)
	mux.HandleFunc("GET /api/scans/{sid}", s.handleGetScan)
	mux.HandleFunc("POST /api/scans/{sid}/stop", s.handleStopScan)

	mux.HandleFunc("GET /api/vulnerabilities", s.handleListVulns)
	mux.HandleFunc("GET /api/dashboard", s.handleDashboard)

	// 静态前端（可选）
	if s.cfg.StaticDir != "" {
		if _, err := os.Stat(s.cfg.StaticDir); err == nil {
			mux.Handle("/", http.FileServer(http.Dir(s.cfg.StaticDir)))
		}
	}

	var h http.Handler = mux
	h = s.cors(h)
	h = s.rbac.Gate(h)
	return h
}

// ── 工具函数 ─────────────────────────────────────────────────────────
func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func readJSON(r *http.Request, v any) error {
	defer r.Body.Close()
	return json.NewDecoder(r.Body).Decode(v)
}

func mustRaw(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func usersToRaw(users map[string]*model.User) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	for k, u := range users {
		out[k] = mustRaw(u)
	}
	return out
}

func rolesToRaw(roles map[string]*model.Role) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	for k, r := range roles {
		out[k] = mustRaw(r)
	}
	return out
}

func scansToRaw(scans map[string]*model.Scan) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	for k, sc := range scans {
		out[k] = mustRaw(sc)
	}
	return out
}

func vulnsToRaw(vulns map[string]*model.Vuln) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	for k, v := range vulns {
		out[k] = mustRaw(v)
	}
	return out
}

func loadUsers(m *rbac.Manager, raw map[string]json.RawMessage) {
	for k, blob := range raw {
		var u model.User
		if json.Unmarshal(blob, &u) == nil {
			m.Users[k] = &u
		}
	}
}

func loadRoles(m *rbac.Manager, raw map[string]json.RawMessage) {
	for k, blob := range raw {
		var r model.Role
		if json.Unmarshal(blob, &r) == nil {
			m.Roles[k] = &r
		}
	}
}

func loadSettings(s *Server, raw map[string]json.RawMessage) {
	blob, ok := raw["items"]
	if !ok {
		return
	}
	var m map[string]any
	if json.Unmarshal(blob, &m) == nil {
		s.settings = m
	}
}

func loadScans(e *scanner.Engine, raw map[string]json.RawMessage) {
	out := map[string]*model.Scan{}
	for k, blob := range raw {
		var sc model.Scan
		if json.Unmarshal(blob, &sc) == nil {
			out[k] = &sc
		}
	}
	e.SetScans(out)
}

func loadVulns(e *scanner.Engine, raw map[string]json.RawMessage) {
	out := map[string]*model.Vuln{}
	for k, blob := range raw {
		var v model.Vuln
		if json.Unmarshal(blob, &v) == nil {
			out[k] = &v
		}
	}
	e.SetVulns(out)
}

func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(s.cfg.CORSOrigins) > 0 {
			origin := r.Header.Get("Origin")
			for _, o := range s.cfg.CORSOrigins {
				if o == origin || o == "*" {
					w.Header().Set("Access-Control-Allow-Origin", origin)
					w.Header().Set("Vary", "Origin")
					break
				}
			}
			if r.Method == http.MethodOptions {
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// pathValue 取 Go 1.22 路径变量。
func pathValue(r *http.Request, name string) string {
	return r.PathValue(name)
}

// requestIP 取客户端 IP（X-Forwarded-For 优先）。
func requestIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.Split(xff, ",")[0]
	}
	return strings.Split(r.RemoteAddr, ":")[0]
}
