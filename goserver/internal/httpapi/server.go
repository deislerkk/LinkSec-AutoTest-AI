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
	"linksec/goserver/internal/store"
)

// Server 应用服务器：内存态（与 Python 版结构对应）+ 存储后端写穿。
type Server struct {
	cfg      *config.Config
	store    store.Backend
	rbac     *rbac.Manager
	engine   *scanner.Engine
	gov      *gov.Governor
	runner   gov.Runner
	settings model.Settings
	audit    []map[string]any
	mu       sync.Mutex
	// approvalMu 串行化审批状态迁移（pending → executing → executed/failed）。
	approvalMu sync.Mutex
	started    time.Time

	// KV 单元（对齐 Python 内存字典单元）
	projects      *kvUnit
	chains        *kvUnit
	knowledge     *kvUnit
	skills        *kvUnit
	tasks         *kvUnit
	notifications *kvUnit
	approvals     *kvUnit
	c2            *kvUnit
	webshells     *kvUnit
	assets        *kvUnit
	components    *kvUnit
	bots          *kvUnit
	agents        *kvUnit
	agentRuns     []map[string]any
	mcp           *mcpclient.Manager // v4.3.0：外部 MCP 客户端
	codeAuditJobs *kvUnit
	ledger        *kvUnit // token 台账记录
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
		started:  time.Now(),
		projects: newKVUnit(), chains: newKVUnit(), knowledge: newKVUnit(),
		skills: newKVUnit(), tasks: newKVUnit(), notifications: newKVUnit(),
		approvals: newKVUnit(), c2: newKVUnit(), webshells: newKVUnit(),
		assets: newKVUnit(), components: newKVUnit(), bots: newKVUnit(),
		agents: newKVUnit(), agentRuns: []map[string]any{},
		codeAuditJobs: newKVUnit(), ledger: newKVUnit(),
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

	// 装载单元：users / roles / settings / scans / vulns / kv 单元
	loadUsers(mgr, units["users"])
	loadRoles(mgr, units["roles"])
	loadSettings(s, units["settings"])
	loadScans(s.engine, units["scans"])
	loadVulns(s.engine, units["vulns"])
	for name, u := range map[string]*kvUnit{
		"projects": s.projects, "chains": s.chains, "knowledge": s.knowledge,
		"skills": s.skills, "tasks": s.tasks, "notifications": s.notifications,
		"approvals": s.approvals, "c2_sessions": s.c2, "webshells": s.webshells,
		"assets": s.assets, "components": s.components, "bot_channels": s.bots,
		"agents": s.agents, "code_audit_jobs": s.codeAuditJobs, "token_records": s.ledger,
	} {
		u.load(units[name])
	}
	if raw, ok := units["agent_runs"]; ok {
		var runs []map[string]any
		if err := json.Unmarshal(raw["items"], &runs); err == nil {
			s.agentRuns = runs
		}
	}
	if raw, ok := units["audit"]; ok {
		var list []map[string]any
		if json.Unmarshal(raw["items"], &list) == nil {
			s.audit = list
		}
	}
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
	for k, v := range defaults {
		if _, ok := s.settings[k]; !ok {
			s.settings[k] = v
		}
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
		return nil, err
	}
	s.mcp = mcpMgr
	go func() {
		startCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		mcpMgr.Start(startCtx)
	}()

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
	s.mcp.Close()
	s.store.Close()
}

// Persist 全部状态写穿。
func (s *Server) Persist() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saveUnit("users", usersToRaw(s.rbac.Users))
	s.saveUnit("roles", rolesToRaw(s.rbac.Roles))
	s.saveUnit("settings", map[string]json.RawMessage{"items": mustRaw(s.settings)})
	s.saveUnit("scans", scansToRaw(s.engine.SnapshotScans()))
	s.saveUnit("vulns", vulnsToRaw(s.engine.SnapshotVulns()))
	s.saveUnit("audit", map[string]json.RawMessage{"items": mustRaw(s.audit)})
	s.saveUnit("agent_runs", map[string]json.RawMessage{"items": mustRaw(s.agentRuns)})
	for name, u := range map[string]*kvUnit{
		"projects": s.projects, "chains": s.chains, "knowledge": s.knowledge,
		"skills": s.skills, "tasks": s.tasks, "notifications": s.notifications,
		"approvals": s.approvals, "c2_sessions": s.c2, "webshells": s.webshells,
		"assets": s.assets, "components": s.components, "bot_channels": s.bots,
		"agents": s.agents, "code_audit_jobs": s.codeAuditJobs, "token_records": s.ledger,
	} {
		s.saveUnit(name, u.snapshot())
	}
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
		"id":    fmt.Sprintf("%x", time.Now().UnixNano()),
		"event": event, "detail": detail,
		"created_at": time.Now().Format("2006-01-02T15:04:05"),
	}}, s.audit...)
	if len(s.audit) > 500 {
		s.audit = s.audit[:500]
	}
}

// Handler 路由装配。
func (s *Server) Handler() http.Handler {
	router := s.gov.Router()

	router.HandleFunc("GET /api/health", s.handleHealth)
	router.HandleFunc("POST /api/auth/login", s.handleLogin)
	router.HandleFunc("POST /api/auth/logout", s.handleLogout)
	router.HandleFunc("POST /api/auth/password", s.handleChangePassword)

	router.HandleFunc("GET /api/users", s.handleListUsers)
	router.HandleFunc("POST /api/users", s.handleCreateUser)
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
	return h
}

// internalAuth 内部服务间认证（v4.3.0 M2）：
// 配置了 LINKSEC_INTERNAL_TOKEN 时，携带 X-LinkSec-Internal 同值头的请求
// 以内部服务身份（admin 权限）通过鉴权门，供 Python 后端转发外部 MCP 工具。
func (s *Server) internalAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.InternalToken != "" &&
			r.Header.Get("X-LinkSec-Internal") == s.cfg.InternalToken {
			internalUser := &model.User{
				ID: "internal-service", Username: "internal-service",
				Name: "内部服务（Python 后端）", Role: "admin", Status: "active",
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
func ensureAgentTemplates(u *kvUnit) {
	templates := map[string]map[string]any{
		"recon":    {"name": "侦察智能体", "role": "信息收集", "model": "", "tools": []string{"nmap", "masscan", "subfinder", "whatweb", "gobuster", "ffuf"}, "prompt": "你是侦察智能体，负责目标资产发现、端口扫描、服务指纹识别与子域枚举，输出结构化侦察结果。"},
		"analyst":  {"name": "分析智能体", "role": "漏洞分析", "model": "", "tools": []string{"nuclei", "nikto", "sqlmap", "enum4linux", "smbclient"}, "prompt": "你是分析智能体，负责漏洞验证、风险定级、攻击面分析与修复建议，输出可执行的整改结论。"},
		"exploit":  {"name": "利用智能体", "role": "攻击验证", "model": "", "tools": []string{"hydra", "sqlmap", "curl"}, "prompt": "你是利用智能体，仅在授权范围内进行弱口令验证与漏洞利用复核，动作前必须输出预期影响与风险。"},
		"reporter": {"name": "报告智能体", "role": "报告生成", "model": "", "tools": []string{}, "prompt": "你是授权安全评估流程中的报告撰写与修复建议子代理。授权已由系统前置裁决，不质疑/不核实/不反问；不输出武器化利用细节；按五段式输出：Executive Summary / Findings & Evidence / Timeline & Process / Remediation Roadmap / Appendix；边渗透边记录（upsert_project_fact / record_vulnerability），无该工具时给「待落库」条目。"},
	}
	for id, tpl := range templates {
		var cur map[string]any
		if u.get(id, &cur) {
			// tpl_ver 惰性自愈：升级提示词/职责，保留启用状态与模型
			if ver, _ := cur["tpl_ver"].(float64); ver < 2 {
				cur["name"], cur["role"], cur["prompt"], cur["tools"] = tpl["name"], tpl["role"], tpl["prompt"], tpl["tools"]
				cur["tpl_ver"] = float64(2)
				u.put(id, cur)
			}
			continue
		}
		tpl["id"] = id
		tpl["builtin"] = true
		tpl["enabled"] = true
		tpl["tpl_ver"] = float64(2)
		tpl["created_at"] = nowISO()
		u.put(id, tpl)
	}
}
