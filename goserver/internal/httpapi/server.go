// Package httpapi HTTP 服务：路由装配 + 状态装载/持久化 + 审计中间件。
package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"linksec/goserver/internal/config"
	"linksec/goserver/internal/gov"
	"linksec/goserver/internal/mcpclient"
	"linksec/goserver/internal/model"
	"linksec/goserver/internal/rbac"
	"linksec/goserver/internal/scanner"
	"linksec/goserver/internal/state"
	"linksec/goserver/internal/store"
	"linksec/goserver/internal/tools"
)

// Server 应用服务器：内存态由状态模块拥有，写入先标记脏记录，请求结束统一 flush。
type Server struct {
	cfg      *config.Config
	state    *state.Store
	rbac     *rbac.Manager
	engine   *scanner.Engine
	gov      *gov.Governor
	runner   gov.Runner
	routerMu sync.Mutex
	router   *gov.Router // Handler() 装配的路由表，供契约/审计枚举（Routes）
	settings model.Settings
	mu       sync.Mutex // 保护 settings 聚合（单个持久化记录）
	// approvalMu 串行化审批状态迁移（pending → executing → executed/failed）。
	approvalMu sync.Mutex
	started    time.Time

	// 记录单元（unit → key → JSON）
	projects      *state.Unit
	chains        *state.Unit
	knowledge     *state.Unit
	skills        *state.Unit
	tasks         *state.Unit
	notifications *state.Unit
	approvals     *state.Unit
	c2            *state.Unit
	webshells     *state.Unit
	assets        *state.Unit
	components    *state.Unit
	bots          *state.Unit
	agents        *state.Unit
	codeAuditJobs *state.Unit
	ledger        *state.Unit

	// 归属其它模块、但由同一状态模块持久化的记录单元
	users      *state.Unit
	roles      *state.Unit
	scans      *state.Unit
	scanLogs   *state.Unit
	vulns      *state.Unit
	authSecret *state.Unit

	// 单记录集合（整体替换，但只在变更时写一条记录）
	settingsUnit  *state.Unit
	auditUnit     *state.Unit
	agentRunsUnit *state.Unit
	agentRuns     []map[string]any
	toolEvidence  *state.Unit

	mcp *mcpclient.Manager // v4.3.0：外部 MCP 客户端

	// 工具模块：目录是 schema 的唯一来源，调用器是唯一执行入口（ADR-0004）。
	toolCatalog *tools.Catalog
	toolInvoker *tools.Invoker
}

// Option 装配可替换的组件（目前只有扫描引擎）。
// 测试用 scannertest 装配假执行器，扫描全链路不产生真实进程。
type Option func(*Server)

// WithEngine 用给定引擎替换默认引擎。
func WithEngine(e *scanner.Engine) Option {
	return func(s *Server) { s.engine = e }
}

// New 装配服务器：打开存储 → 装载状态 → 建 RBAC/引擎。
func New(cfg *config.Config) (*Server, error) {
	backend, err := store.Open(cfg)
	if err != nil {
		return nil, err
	}
	return NewWithBackend(cfg, backend)
}

// NewWithBackend 用已打开的存储后端装配服务器。
// 生产走 New；测试注入内存后端与假扫描引擎，断言「写了哪几条记录」。
func NewWithBackend(cfg *config.Config, backend store.Backend, opts ...Option) (*Server, error) {
	st, err := state.Open(backend)
	if err != nil {
		_ = backend.Close()
		return nil, err
	}
	s := &Server{
		cfg: cfg, state: st, engine: scanner.NewEngine(),
		settings: model.Settings{}, agentRuns: []map[string]any{},
		started: time.Now(),
	}
	for _, opt := range opts {
		opt(s)
	}
	s.projects = st.Unit("projects")
	s.chains = st.Unit("chains")
	s.knowledge = st.Unit("knowledge")
	s.skills = st.Unit("skills")
	s.tasks = st.Unit("tasks")
	s.notifications = st.Unit("notifications")
	s.approvals = st.Unit("approvals")
	s.c2 = st.Unit("c2_sessions")
	s.webshells = st.Unit("webshells")
	s.assets = st.Unit("assets")
	s.components = st.Unit("components")
	s.bots = st.Unit("bot_channels")
	s.agents = st.Unit("agents")
	s.codeAuditJobs = st.Unit("code_audit_jobs")
	s.ledger = st.Unit("token_records")
	s.users = st.Unit("users")
	s.roles = st.Unit("roles")
	s.scans = st.Unit("scans")
	s.scanLogs = st.Unit("scan_logs")
	s.vulns = st.Unit("vulns")
	s.authSecret = st.Unit("auth_secret")
	s.settingsUnit = st.Unit("settings")
	s.auditUnit = st.Unit("audit")
	s.agentRunsUnit = st.Unit("agent_runs")
	s.toolEvidence = st.Unit("tool_evidence")
	s.engine.SetRecorder(engineRecorder{s: s})

	// auth_secret：env 优先，其次持久化记录，最后生成一次
	secret := cfg.TokenSecret
	if v, ok := s.authSecret.GetRaw("v"); ok {
		_ = json.Unmarshal(v, &secret)
	}
	mgr, err := rbac.New(secret, cfg.TokenTTL)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	s.rbac = mgr

	// 装载各模块状态；写穿接缝在装载完成后装配，避免把恢复动作当成变更。
	loadUsers(mgr, s.users.Items())
	loadRoles(mgr, s.roles.Items())
	mgr.SetRecorder(rbacRecorder{s: s})
	if cfg.TokenSecret == "" {
		if _, ok := s.authSecret.GetRaw("v"); !ok {
			blob, _ := json.Marshal(mgr.Secret())
			s.authSecret.PutRaw("v", blob)
		}
	}
	loadSettings(s)
	loadAgentRuns(s)
	loadAudit(s)
	loadScans(s)
	loadVulns(s)

	// 智能体内置模板（对齐 agents.AGENT_TEMPLATES + tpl_ver 惰性自愈）
	ensureAgentTemplates(s.agents)

	// 设置默认值（对齐 Python ext_v3 setdefault 语义，直接写真实字典）
	defaults := map[string]any{
		"auth_enabled": true, "approval_mode": false, "approval_admin_bypass": false,
		"ai_mode": "single", "llm_provider": "", "llm_model": "", "llm_api_key": "",
		"llm_base_url": "", "c2_enabled": false, "webshell_enabled": false,
		"terminal_enabled": false, "max_concurrent_scans": float64(3),
		"default_profile": "full_pentest", "timeout_seconds": float64(600),
	}
	settingsChanged := false
	for k, v := range defaults {
		if _, ok := s.settings[k]; !ok {
			s.settings[k] = v
			settingsChanged = true
		}
	}
	if settingsChanged {
		s.settingsUnit.Put("items", s.settings)
	}
	mgr.BindAuth(func() bool {
		b, _ := s.settings["auth_enabled"].(bool)
		return b
	})

	// 治理模块：动作目录 + 决策点 + 执行器注册表。终端执行经 Runner 接缝，
	// 生产使用带超时的 ShellRunner，测试注入假实现，不会跑真实命令。
	s.runner = gov.ShellRunner{Timeout: 30 * time.Second}
	s.setupGovernance()
	s.reconcileApprovals()

	// v4.3.0（M2）：外部 MCP 客户端（无配置时退化为空实现）
	mcpMgr, err := mcpclient.New(mcpclient.DefaultPath())
	if err != nil {
		_ = s.state.Close()
		return nil, err
	}
	s.mcp = mcpMgr
	s.setupToolCatalog()
	go func() {
		startCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		mcpMgr.Start(startCtx)
	}()

	// 重启中断标记（对齐 v3.9 语义）：策略由扫描引擎拥有。
	s.engine.MarkInterrupted()

	// 启动装载产生的默认值/密钥/迁移记录先落一次盘，再交给后台定时器。
	if err := s.state.Flush(); err != nil {
		log.Printf("[go-server] 启动落盘失败: %v", err)
	}
	// 扫描日志等非请求路径产生的记录依赖后台定时器落盘；测试可设 0 关闭。
	s.state.StartAutoFlush(time.Duration(cfg.FlushMS) * time.Millisecond)
	log.Printf("[go-server] 已装载 %d 用户 / %d 角色 / %d 扫描 / %d 漏洞（存储：%s）",
		len(mgr.Users), len(mgr.Roles), len(s.engine.Snapshots()), len(s.engine.Vulns()),
		backendName(cfg))
	return s, nil
}

func backendName(cfg *config.Config) string {
	if cfg.PGDSN != "" {
		return "Postgres"
	}
	return "SQLite"
}

// Close 取消运行中的扫描、停止落盘定时器、flush 脏记录并关闭后端。
func (s *Server) Close() {
	// 先让扫描 goroutine 停下，避免它们在存储关闭之后继续写记录。
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	s.engine.Shutdown(shutdownCtx)
	cancel()
	if s.mcp != nil {
		s.mcp.Close()
	}
	if err := s.state.Close(); err != nil {
		log.Printf("[go-server] 关闭存储失败: %v", err)
	}
}

// engineRecorder 把扫描引擎的记录变化接入状态模块。
type engineRecorder struct{ s *Server }

func (r engineRecorder) ScanChanged(sc *model.Scan) {
	if sc == nil {
		return
	}
	r.s.scans.Put(sc.ID, scanRecord(sc))
}

func (r engineRecorder) ScanLogAppended(scanID string, seq int, entry model.LogEntry) {
	r.s.scanLogs.PutRaw(scanLogKey(scanID, seq), mustRaw(entry))
}

// scanLogKey 把扫描日志变成独立记录：key = scanID/序号。
// 追加一条日志只写一条记录，不重写该扫描已有的日志。
func scanLogKey(scanID string, seq int) string {
	return fmt.Sprintf("%s/%08d", scanID, seq)
}

func (r engineRecorder) VulnChanged(v *model.Vuln) {
	if v == nil {
		return
	}
	r.s.vulns.Put(v.ID, v)
}

// scanRecord 扫描元数据记录：日志是独立记录，不能塞进扫描记录里。
func scanRecord(sc *model.Scan) *model.Scan {
	cp := *sc
	cp.Logs = nil
	return &cp
}

// rbacRecorder 把用户/角色变化接到各自单元。
type rbacRecorder struct{ s *Server }

func (r rbacRecorder) UserChanged(u *model.User)    { r.s.users.Put(u.Username, u) }
func (r rbacRecorder) UserRemoved(username string)  { r.s.users.Delete(username) }
func (r rbacRecorder) RoleChanged(role *model.Role) { r.s.roles.Put(role.ID, role) }
func (r rbacRecorder) RoleRemoved(id string)        { r.s.roles.Delete(id) }

// flushAfter 是请求级落盘点：handler 只改内存，请求结束时统一写脏记录。
func (s *Server) flushAfter(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if err := s.state.Flush(); err != nil {
				log.Printf("[go-server] 落盘失败: %v", err)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// Audit 审计留痕：每条事件是独立记录，避免每次请求重写整份审计列表。
func (s *Server) Audit(event, detail string) {
	now := time.Now()
	id := fmt.Sprintf("%016x-%s", now.UnixNano(), genID())
	s.auditUnit.Put(id, map[string]any{
		"id": id, "event": event, "detail": detail,
		"created_at": now.Format("2006-01-02T15:04:05"),
	})
	if s.auditUnit.Len() > 500 {
		keys := s.auditUnit.Keys()
		for _, k := range keys[:len(keys)-500] {
			s.auditUnit.Delete(k)
		}
	}
}

// Handler 路由装配。
func (s *Server) Handler() http.Handler {
	router := s.gov.Router()

	router.HandleFunc("GET /api/health", s.handleHealth)
	router.HandleFunc("POST /api/auth/login", s.handleLogin)
	router.HandleFunc("POST /api/auth/logout", s.handleLogout)
	router.HandleFunc("POST /api/auth/password", s.handleChangePassword)
	// Python 基线的 PUT /api/auth/password 保留为契约别名；新前端使用 POST。
	router.HandleFunc("PUT /api/auth/password", s.handleChangePassword)

	router.HandleFunc("GET /api/users", s.handleListUsers)
	router.HandleFunc("POST /api/users", s.handleCreateUser)
	router.HandleFunc("PUT /api/users/{username}", s.handleUpdateUser)
	router.HandleFunc("DELETE /api/users/{username}", s.handleDeleteUser)

	router.HandleFunc("GET /api/roles", s.handleListRoles)
	router.HandleFunc("GET /api/roles/catalog", s.handleRolesCatalog)
	router.HandleFunc("POST /api/roles", s.handleCreateRole)
	router.HandleFunc("PUT /api/roles/{rid}", s.handleUpdateRole)
	router.HandleFunc("DELETE /api/roles/{rid}", s.handleDeleteRole)

	router.HandleFunc("GET /api/settings", s.handleGetSettings)
	router.HandleFunc("PUT /api/settings", s.handlePutSettings)

	router.HandleFunc("GET /api/scans", s.handleListScans)
	router.HandleFunc("POST /api/scans", s.handleCreateScan)
	router.HandleFunc("GET /api/scans/{sid}", s.handleGetScan)
	router.HandleFunc("GET /api/scans/{sid}/stream", s.handleScanStream)
	router.HandleFunc("POST /api/scans/{sid}/stop", s.handleStopScan)

	router.HandleFunc("GET /api/vulnerabilities", s.handleListVulns)
	router.HandleFunc("GET /api/vulnerabilities/{vid}", s.handleGetVuln)
	router.HandleFunc("POST /api/vulnerabilities/{vid}/status", s.handleVulnStatus)
	router.HandleFunc("GET /api/dashboard", s.handleDashboard)

	// v4.0 P1：扩展模块路由（与 Python 版契约对齐）
	s.registerProjects(router)
	s.registerChains(router)
	s.registerKnowledgeSkills(router)
	s.registerTasksNotifications(router)
	s.registerC2(router)
	s.registerAssets(router)
	s.registerBots(router)
	s.registerApprovals(router)
	s.registerAgents(router)
	s.registerTools(router)
	s.registerCodeAudit(router)
	s.registerAI(router)
	router.HandleFunc("GET /api/auth/me", s.handleAuthMe)
	router.HandleFunc("GET /api/audit", s.handleListAudit)
	router.HandleFunc("GET /api/storage/info", s.handleStorageInfo)

	// 静态前端（可选）
	if s.cfg.StaticDir != "" {
		if _, err := os.Stat(s.cfg.StaticDir); err == nil {
			router.Handle("/", http.FileServer(http.Dir(s.cfg.StaticDir)))
		}
	}

	router.HandleFunc("GET /api/tools", s.handleListAgentTools)
	router.HandleFunc("POST /api/tools/call", s.handleToolsCall)

	// 非受治理路由：RBAC 鉴权门 + ServeMux。
	// 受治理路由：治理门在鉴权门之前识别，身份 / 权限 / 能力开关 / 危险命令 /
	// 审批全部由同一个决策点裁决，命中后直达 handler（不经过 mux，也不回环）。
	var h http.Handler = router
	h = s.rbac.Gate(h)
	h = router.Gate(h)
	h = s.cors(h)
	// internalAuth 必须在最外层：先注入内部服务身份，再进入治理 / 鉴权门。
	h = s.internalAuth(h)
	// 请求级落盘点在最外层：任何 handler 的变更都在响应结束后统一 flush。
	h = s.flushAfter(h)
	// 路由表在装配完成后才对外可见，Routes() 不会读到半成品。
	s.routerMu.Lock()
	s.router = router
	s.routerMu.Unlock()
	return h
}

// Routes 返回当前 HTTP 服务承诺的路由表（method + path + 治理动作）。
// 契约夹具用它断言「删除 Python 基线后没有丢路由」；测试与审计不需要
// 解析源码，也不需要启动监听端口。
func (s *Server) Routes() []gov.RouteInfo {
	s.routerMu.Lock()
	router := s.router
	s.routerMu.Unlock()
	if router == nil {
		s.Handler()
		s.routerMu.Lock()
		router = s.router
		s.routerMu.Unlock()
	}
	return router.Routes()
}

// internalAuth 内部服务间认证（兼容保留）：
// 配置了 LINKSEC_INTERNAL_TOKEN 时，携带 X-LinkSec-Internal 同值头的请求
// 以内部服务身份（admin 权限）通过鉴权门。单一后端不再依赖这条路径。
func (s *Server) internalAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.InternalToken != "" &&
			r.Header.Get("X-LinkSec-Internal") == s.cfg.InternalToken {
			internalUser := &model.User{
				ID: "internal-service", Username: "internal-service",
				Name: "内部服务", Role: "admin", Status: "active",
			}
			next.ServeHTTP(w, rbac.WithUser(r, internalUser))
			return
		}
		next.ServeHTTP(w, r)
	})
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

func loadSettings(s *Server) {
	var m map[string]any
	if s.settingsUnit.Get("items", &m) {
		s.settings = m
	}
}

func loadAgentRuns(s *Server) {
	raw, ok := s.agentRunsUnit.GetRaw("items")
	if !ok {
		return
	}
	var runs []map[string]any
	if json.Unmarshal(raw, &runs) == nil {
		s.agentRuns = runs
	}
}

// loadAudit 兼容旧版「audit/items = 列表」快照：拆成单条审计记录。
func loadAudit(s *Server) {
	raw, ok := s.auditUnit.GetRaw("items")
	if !ok {
		return
	}
	var list []map[string]any
	if json.Unmarshal(raw, &list) != nil {
		return // 保留旧数据，下一次启动再尝试
	}
	for _, rec := range list {
		id := orStr(rec["id"], "")
		if id == "" {
			id = fmt.Sprintf("%016x-%s", time.Now().UnixNano(), genID())
		}
		for {
			if _, exists := s.auditUnit.GetRaw(id); !exists {
				break
			}
			id = id + "-" + genID()
		}
		s.auditUnit.Put(id, rec)
	}
	s.auditUnit.Delete("items")
}

// loadScans 装载扫描元数据与独立日志记录。旧的「日志内嵌在扫描记录里」
// 或「scan_logs/<scanID> = 数组」格式会在装载时迁移成逐条日志记录。
func loadScans(s *Server) {
	logsByScan := map[string][]model.LogEntry{}
	for _, key := range s.scanLogs.Keys() {
		raw, ok := s.scanLogs.GetRaw(key)
		if !ok {
			continue
		}
		if scanID, _, ok := strings.Cut(key, "/"); ok {
			var entry model.LogEntry
			if json.Unmarshal(raw, &entry) == nil {
				logsByScan[scanID] = append(logsByScan[scanID], entry)
			}
			continue
		}
		// 旧格式：key=scanID，value=[]LogEntry
		var logs []model.LogEntry
		if json.Unmarshal(raw, &logs) != nil {
			continue
		}
		logsByScan[key] = append(logsByScan[key], logs...)
		for i, entry := range logs {
			s.scanLogs.PutRaw(scanLogKey(key, i), mustRaw(entry))
		}
		s.scanLogs.Delete(key)
	}

	out := map[string]*model.Scan{}
	for k, blob := range s.scans.Items() {
		var sc model.Scan
		if json.Unmarshal(blob, &sc) != nil {
			continue
		}
		if logs, hasLogs := logsByScan[k]; hasLogs {
			sc.Logs = logs
		} else if len(sc.Logs) > 0 {
			// 旧格式：日志内嵌在扫描记录里。先把每条日志写成独立记录；
			// 扫描记录里的旧副本保留到下一次 ScanChanged，避免启动迁移丢日志。
			for i, entry := range sc.Logs {
				s.scanLogs.PutRaw(scanLogKey(k, i), mustRaw(entry))
			}
		}
		out[k] = &sc
	}
	s.engine.SetScans(out)
}

func loadVulns(s *Server) {
	out := map[string]*model.Vuln{}
	for k, blob := range s.vulns.Items() {
		var v model.Vuln
		if json.Unmarshal(blob, &v) == nil {
			out[k] = &v
		}
	}
	s.engine.SetVulns(out)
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

// currentUser 当前登录用户。
func currentUser(r *http.Request) *model.User {
	return rbac.CurrentUser(r)
}

func publicUser(u *model.User) map[string]any {
	return model.PublicUser(u)
}

func userOr(u *model.User) string {
	if u == nil {
		return ""
	}
	return u.Username
}

// settingsSnapshot 设置快照。
func (s *Server) settingsSnapshot() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]any{}
	for k, v := range s.settings {
		out[k] = v
	}
	return out
}

// validateWebhookURL 校验 Webhook URL（v4.2.0 F7 加固：DNS 解析 + 全私网段 + 数字/八进制 IP 归一化）。
func validateWebhookURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("URL 格式非法")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("仅支持 http/https")
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("缺少主机名")
	}
	// 解析为 IP 列表：字面 IP（含十进制/八进制/十六进制写法）或 DNS 查询
	ips := []net.IP{}
	if ip := net.ParseIP(host); ip != nil {
		ips = append(ips, ip)
	} else if ip := parseFlexIP(host); ip != nil {
		ips = append(ips, ip)
	} else {
		resolved, err := net.LookupIP(host)
		if err != nil {
			return fmt.Errorf("无法解析主机")
		}
		ips = resolved
	}
	for _, ip := range ips {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
			ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
			return fmt.Errorf("禁止指向内网/回环/保留地址：%s", ip)
		}
	}
	return nil
}

// parseFlexIP 归一化十进制（2130706433）、八进制（0177.0.0.1）、十六进制（0x7f000001）IP 写法。
func parseFlexIP(s string) net.IP {
	clean := strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	if !regexp.MustCompile(`^[0-9]+$`).MatchString(clean) {
		return nil
	}
	v, err := strconv.ParseUint(clean, 10, 32)
	if err != nil || v > math.MaxUint32 {
		return nil
	}
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

// httpPostJSON 发送 JSON POST（带超时与逐跳 SSRF 复校），返回状态码与响应体。
func httpPostJSON(target string, body []byte, timeoutSec int) (int, string) {
	client := &http.Client{
		Timeout: time.Duration(timeoutSec) * time.Second,
		// v4.2.0（F7）：重定向逐跳复校，禁止跳向内网
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if err := validateWebhookURL(req.URL.String()); err != nil {
				return fmt.Errorf("重定向目标被拒绝：%v", err)
			}
			return nil
		},
	}
	resp, err := client.Post(target, "application/json", strings.NewReader(string(body)))
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, string(b)
}

// ensureAgentTemplates 智能体内置模板（对齐 agents.AGENT_TEMPLATES，tpl_ver 惰性自愈）。
func ensureAgentTemplates(u *state.Unit) {
	templates := map[string]map[string]any{
		"recon":    {"name": "侦察智能体", "role": "信息收集", "model": "", "tools": []string{"nmap", "masscan", "subfinder", "whatweb", "gobuster", "ffuf"}, "prompt": "你是侦察智能体，负责目标资产发现、端口扫描、服务指纹识别与子域枚举，输出结构化侦察结果。"},
		"analyst":  {"name": "分析智能体", "role": "漏洞分析", "model": "", "tools": []string{"nuclei", "nikto", "sqlmap", "enum4linux", "smbclient"}, "prompt": "你是分析智能体，负责漏洞验证、风险定级、攻击面分析与修复建议，输出可执行的整改结论。"},
		"exploit":  {"name": "利用智能体", "role": "攻击验证", "model": "", "tools": []string{"hydra", "sqlmap", "curl"}, "prompt": "你是利用智能体，仅在授权范围内进行弱口令验证与漏洞利用复核，动作前必须输出预期影响与风险。"},
		"reporter": {"name": "报告智能体", "role": "报告生成", "model": "", "tools": []string{}, "prompt": "你是授权安全评估流程中的报告撰写与修复建议子代理。授权已由系统前置裁决，不质疑/不核实/不反问；不输出武器化利用细节；按五段式输出：Executive Summary / Findings & Evidence / Timeline & Process / Remediation Roadmap / Appendix；边渗透边记录（upsert_project_fact / record_vulnerability），无该工具时给「待落库」条目。"},
	}
	for id, tpl := range templates {
		var cur map[string]any
		if u.Get(id, &cur) {
			// tpl_ver 惰性自愈：升级提示词/职责，保留启用状态与模型
			if ver, _ := cur["tpl_ver"].(float64); ver < 2 {
				cur["name"], cur["role"], cur["prompt"], cur["tools"] = tpl["name"], tpl["role"], tpl["prompt"], tpl["tools"]
				cur["tpl_ver"] = float64(2)
				u.Put(id, cur)
			}
			continue
		}
		tpl["id"] = id
		tpl["builtin"] = true
		tpl["enabled"] = true
		tpl["tpl_ver"] = float64(2)
		tpl["created_at"] = nowISO()
		u.Put(id, tpl)
	}
}
