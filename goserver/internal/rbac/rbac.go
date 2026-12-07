// Package rbac 平台 RBAC（v3.12 语义对齐：无状态签名 token + 改密吊销 + 权限目录）。
package rbac

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/scrypt"

	"linksec/goserver/internal/model"
)

// 内置角色与权限目录（对齐 Python rbac.ROLE_PERMS / PERM_CATALOG）。
var RoleNames = map[string]string{
	"admin": "管理员", "operator": "操作员", "viewer": "观察员",
}

var rolePerms = map[string][]string{
	"admin": {"*"},
	"operator": {"scan:write", "vuln:write", "asset:write", "chain:write", "c2:write",
		"webshell:write", "terminal:write", "knowledge:write", "skill:write",
		"task:write", "bot:write", "approval:write", "report:write", "project:write"},
	"viewer": {},
}

var PermCatalog = map[string]string{
	"scan:write": "扫描任务", "vuln:write": "漏洞管理", "asset:write": "资产管理",
	"chain:write": "攻击链", "project:write": "项目管理", "report:write": "报告/AI 分析",
	"c2:write": "C2 框架", "webshell:write": "WebShell", "terminal:write": "终端",
	"knowledge:write": "知识库", "skill:write": "技能包", "task:write": "任务管理",
	"bot:write": "机器人/通知", "approval:write": "审批中心",
	"users:write": "用户管理", "roles:write": "角色管理", "agent:write": "智能体管理",
	"settings:write": "系统设置",
}

// 资源写权限映射（auth gate 用，对齐 Python RESOURCE_WRITE）。
var ResourceWrite = map[string]string{
	"projects": "project:write", "scans": "scan:write", "vulnerabilities": "vuln:write",
	"assets": "asset:write", "chains": "chain:write", "c2": "c2:write",
	"webshells": "webshell:write", "terminal": "terminal:write",
	"knowledge": "knowledge:write", "skills": "skill:write",
	"tasks": "task:write", "bots": "bot:write", "approvals": "approval:write",
	"ai": "report:write", "notifications": "bot:write",
}

// AdminOnlyRes admin 专属资源段。
var AdminOnlyRes = map[string]bool{"users": true, "roles": true}

var roleIDRe = regexp.MustCompile(`^[a-z0-9_-]{2,32}$`)

const (
	scryptN = 1 << 14
	scryptR = 8
	scryptP = 1
)

// HashPassword scrypt 哈希（格式 scrypt$N$r$p$salt$hash，与 Python 版一致）。
func HashPassword(pwd string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk, err := scrypt.Key([]byte(pwd), salt, scryptN, scryptR, scryptP, 32)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("scrypt$%d$%d$%d$%s$%s",
		scryptN, scryptR, scryptP, hex.EncodeToString(salt), hex.EncodeToString(dk)), nil
}

// VerifyPassword 校验密码；返回 (ok, legacy)。legacy 恒为 false（Go 版仅 scrypt）。
func VerifyPassword(pwd, stored string) (bool, bool) {
	parts := strings.Split(stored, "$")
	if len(parts) != 6 || parts[0] != "scrypt" {
		return false, false
	}
	salt, _ := hex.DecodeString(parts[4])
	want, _ := hex.DecodeString(parts[5])
	dk, err := scrypt.Key([]byte(pwd), salt, scryptN, scryptR, scryptP, 32)
	if err != nil {
		return false, false
	}
	return hmac.Equal(dk, want), false
}

// Recorder 是用户/角色记录变化的写穿接缝。
// rbac 只报告哪条记录变了，持久化时机由状态模块决定。
type Recorder interface {
	UserChanged(u *model.User)
	UserRemoved(username string)
	RoleChanged(r *model.Role)
	RoleRemoved(id string)
}

// Manager RBAC 管理器。
type Manager struct {
	Users      map[string]*model.User
	Roles      map[string]*model.Role
	secret     []byte
	tokenTTL   int64
	revoked    map[string]bool // 进程内黑名单（指纹）
	authGetter func() bool     // auth_enabled 读取
	recorder   Recorder
}

// New 创建管理器；secret 为空时随机生成（跨进程一致性由调用方保证：env 或持久化）。
func New(secret string, ttl int64) (*Manager, error) {
	if secret == "" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		secret = hex.EncodeToString(b)
	}
	m := &Manager{
		Users:    map[string]*model.User{},
		Roles:    map[string]*model.Role{},
		secret:   []byte(secret),
		tokenTTL: ttl,
		revoked:  map[string]bool{},
	}
	m.ensureRoles()
	return m, nil
}

func (m *Manager) ensureRoles() {
	for id, name := range RoleNames {
		if _, ok := m.Roles[id]; !ok {
			m.Roles[id] = &model.Role{ID: id, Name: name, Perms: rolePerms[id], Builtin: true}
		}
	}
	if len(m.Users) == 0 {
		h, _ := HashPassword("admin123")
		m.Users["admin"] = &model.User{
			ID: "admin", Username: "admin", Name: "系统管理员", Role: "admin",
			Status: "active", MustChangePwd: true,
			CreatedAt: time.Now().Format("2006-01-02T15:04:05"), PwdHash: h,
		}
	}
}

// Secret 返回签名密钥（供持久化到 auth_secret 单元）。
func (m *Manager) Secret() string { return string(m.secret) }

// SetRecorder 装配记录级写穿接缝（启动装载完成后调用一次）。
func (m *Manager) SetRecorder(r Recorder) { m.recorder = r }

func (m *Manager) recordUser(u *model.User) {
	if m.recorder != nil {
		m.recorder.UserChanged(u)
	}
}

func (m *Manager) recordUserRemoved(username string) {
	if m.recorder != nil {
		m.recorder.UserRemoved(username)
	}
}

func (m *Manager) recordRole(r *model.Role) {
	if m.recorder != nil {
		m.recorder.RoleChanged(r)
	}
}

func (m *Manager) recordRoleRemoved(id string) {
	if m.recorder != nil {
		m.recorder.RoleRemoved(id)
	}
}

// BindAuth 绑定 auth_enabled 读取器。
func (m *Manager) BindAuth(getter func() bool) { m.authGetter = getter }

// AuthEnabled 报告登录保护是否开启（治理门据此决定匿名身份语义）。
func (m *Manager) AuthEnabled() bool { return m.authEnabled() }

// Authenticate 解析调用者身份，但不写响应（治理门在鉴权门前裁决受治理路由）。
// 内部服务身份由上游中间件注入；未登录返回 nil。
func (m *Manager) Authenticate(r *http.Request) *model.User {
	if u := CurrentUser(r); u != nil {
		return u
	}
	// 登录保护关闭时也解析 token：审批中心仍需要身份才能做职责分离。
	return m.Resolve(bearer(r))
}

func (m *Manager) authEnabled() bool {
	if m.authGetter == nil {
		return true
	}
	return m.authGetter()
}

// pv 密码版本指纹（改密吊销；对完整哈希做摘要）。
func pv(u *model.User) string {
	sum := sha256.Sum256([]byte(u.PwdHash))
	return hex.EncodeToString(sum[:])[:12]
}

type tokenPayload struct {
	U  string `json:"u"`
	PV string `json:"pv"`
	T  int64  `json:"t"`
}

// Issue 签发 token。
func (m *Manager) Issue(username string) (string, error) {
	u := m.Users[username]
	if u == nil {
		return "", fmt.Errorf("用户不存在")
	}
	payload, _ := json.Marshal(tokenPayload{U: username, PV: pv(u), T: time.Now().Unix()})
	mac := hmac.New(sha256.New, m.secret)
	mac.Write(payload)
	sig := mac.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(sig), nil
}

// Resolve 校验并解析 token。
func (m *Manager) Resolve(token string) *model.User {
	if token == "" {
		return nil
	}
	parts := strings.SplitN(token, ".", 2)
	if len(parts) != 2 {
		return nil
	}
	payload, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	sig, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	if err1 != nil || err2 != nil {
		return nil
	}
	mac := hmac.New(sha256.New, m.secret)
	mac.Write(payload)
	if !hmac.Equal(mac.Sum(nil), sig) {
		return nil
	}
	var p tokenPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return nil
	}
	if time.Now().Unix()-p.T > m.tokenTTL {
		return nil
	}
	if m.revoked[fp(token)] {
		return nil
	}
	u := m.Users[p.U]
	if u == nil || u.Status != "active" {
		return nil
	}
	if p.PV != pv(u) { // 改密吊销
		return nil
	}
	return u
}

func fp(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])[:16]
}

// Revoke 登出黑名单（本进程尽力而为）。
func (m *Manager) Revoke(token string) { m.revoked[fp(token)] = true }

// Login 登录：成功返回 (token, 用户)。
func (m *Manager) Login(username, password string) (string, *model.User, error) {
	u := m.Users[username]
	if u == nil || u.Status != "active" {
		return "", nil, fmt.Errorf("用户名不存在或已禁用")
	}
	ok, _ := VerifyPassword(password, u.PwdHash)
	if !ok {
		return "", nil, fmt.Errorf("密码错误")
	}
	token, err := m.Issue(username)
	if err != nil {
		return "", nil, err
	}
	u.LastLogin = time.Now().Format("2006-01-02T15:04:05")
	m.recordUser(u)
	return token, u, nil
}

// HasPerm 权限校验（对齐 Python has_perm：角色 perms ∪ 内置默认）。
func (m *Manager) HasPerm(u *model.User, perm string) bool {
	if u == nil {
		return false
	}
	perms := map[string]bool{}
	if r := m.Roles[u.Role]; r != nil {
		for _, p := range r.Perms {
			perms[p] = true
		}
	}
	for _, p := range rolePerms[u.Role] {
		perms[p] = true
	}
	return perms["*"] || perms[perm]
}

// ── 用户管理 ─────────────────────────────────────────────────────────
func (m *Manager) CreateUser(username, password, role, name string) (*model.User, error) {
	if _, ok := m.Users[username]; ok {
		return nil, fmt.Errorf("用户已存在")
	}
	if _, ok := m.Roles[role]; !ok {
		role = "viewer"
	}
	h, err := HashPassword(password)
	if err != nil {
		return nil, err
	}
	u := &model.User{
		ID: username, Username: username, Name: name, Role: role,
		Status: "active", MustChangePwd: true,
		CreatedAt: time.Now().Format("2006-01-02T15:04:05"), PwdHash: h,
	}
	if name == "" {
		u.Name = username
	}
	m.Users[username] = u
	m.recordUser(u)
	return u, nil
}

// UpdateUser 更新用户可变字段（名称/角色/状态/密码）。
// 只暴露指针参数：nil 表示「本次不改该字段」，避免把缺失字段当成清空。
func (m *Manager) UpdateUser(username string, name, role, status, password *string) (*model.User, error) {
	u := m.Users[username]
	if u == nil {
		return nil, fmt.Errorf("用户不存在")
	}
	if role != nil {
		if _, ok := m.Roles[*role]; !ok {
			return nil, fmt.Errorf("角色不存在")
		}
		u.Role = *role
	}
	if name != nil {
		u.Name = *name
	}
	if status != nil {
		if *status != "active" && *status != "disabled" {
			return nil, fmt.Errorf("非法用户状态")
		}
		u.Status = *status
	}
	if password != nil && *password != "" {
		if len(*password) < 8 {
			return nil, fmt.Errorf("新密码至少 8 位")
		}
		h, err := HashPassword(*password)
		if err != nil {
			return nil, err
		}
		u.PwdHash = h
		u.MustChangePwd = true
	}
	m.recordUser(u)
	return u, nil
}

func (m *Manager) DeleteUser(username, by string) error {
	if username == "admin" {
		return fmt.Errorf("不能删除默认管理员")
	}
	if username == by {
		return fmt.Errorf("不能删除自己")
	}
	if _, ok := m.Users[username]; !ok {
		return fmt.Errorf("用户不存在")
	}
	delete(m.Users, username)
	m.recordUserRemoved(username)
	return nil
}

func (m *Manager) ChangePassword(username, old, new string) error {
	u := m.Users[username]
	if u == nil {
		return fmt.Errorf("用户不存在")
	}
	if len(new) < 8 {
		return fmt.Errorf("新密码至少 8 位")
	}
	ok, _ := VerifyPassword(old, u.PwdHash)
	if !ok {
		return fmt.Errorf("原密码错误")
	}
	h, err := HashPassword(new)
	if err != nil {
		return err
	}
	u.PwdHash = h
	u.MustChangePwd = false
	m.recordUser(u)
	return nil // 改密吊销由 pv 指纹机制自动实现
}

// ── 角色管理（v3.11：自定义角色 + 权限组合）───────────────────────────────
func (m *Manager) CreateRole(id, name string, perms []string) (*model.Role, error) {
	id = strings.ToLower(strings.TrimSpace(id))
	if !roleIDRe.MatchString(id) {
		return nil, fmt.Errorf("角色 ID 需为 2-32 位小写字母/数字/下划线/连字符")
	}
	if _, ok := m.Roles[id]; ok {
		return nil, fmt.Errorf("角色已存在")
	}
	if _, builtin := RoleNames[id]; builtin {
		return nil, fmt.Errorf("内置角色不可覆盖")
	}
	for _, p := range perms {
		if _, ok := PermCatalog[p]; !ok {
			return nil, fmt.Errorf("未知权限：%s", p)
		}
	}
	if name == "" {
		name = id
	}
	r := &model.Role{ID: id, Name: name, Perms: dedup(perms), Builtin: false,
		CreatedAt: time.Now().Format("2006-01-02T15:04:05")}
	m.Roles[id] = r
	m.recordRole(r)
	return r, nil
}

func (m *Manager) UpdateRole(id string, name *string, perms []string) (*model.Role, error) {
	if _, builtin := RoleNames[id]; builtin {
		return nil, fmt.Errorf("内置角色不可修改")
	}
	r := m.Roles[id]
	if r == nil {
		return nil, fmt.Errorf("角色不存在")
	}
	if perms != nil {
		for _, p := range perms {
			if _, ok := PermCatalog[p]; !ok {
				return nil, fmt.Errorf("未知权限：%s", p)
			}
		}
		r.Perms = dedup(perms)
	}
	if name != nil && *name != "" {
		r.Name = *name
	}
	m.recordRole(r)
	return r, nil
}

func (m *Manager) DeleteRole(id string) error {
	if _, builtin := RoleNames[id]; builtin {
		return fmt.Errorf("内置角色不可删除")
	}
	for _, u := range m.Users {
		if u.Role == id {
			return fmt.Errorf("仍有用户使用该角色，请先迁移用户")
		}
	}
	if _, ok := m.Roles[id]; !ok {
		return fmt.Errorf("角色不存在")
	}
	delete(m.Roles, id)
	m.recordRoleRemoved(id)
	return nil
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// Gate 中间件：登录保护 + 按资源/方法鉴权（对齐 Python make_auth_gate）。
func (m *Manager) Gate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if path == "/api/auth/login" || path == "/api/health" || !strings.HasPrefix(path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		if !m.authEnabled() {
			// 不强制登录，但携带有效 token 时仍注入身份：
			// 否则「关闭登录保护 + 开启审批」会让审批单无人可批。
			if u := m.Resolve(bearer(r)); u != nil {
				r = withUser(r, u)
			}
			next.ServeHTTP(w, r)
			return
		}
		// v4.3.0（M2）：上游中间件已注入内部服务身份时直接放行
		if CurrentUser(r) != nil {
			next.ServeHTTP(w, r)
			return
		}
		u := m.Resolve(bearer(r))
		if u == nil {
			writeErr(w, http.StatusUnauthorized, "未登录或会话已过期")
			return
		}
		r = withUser(r, u)
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}
		if path == "/api/auth/logout" || path == "/api/auth/password" {
			next.ServeHTTP(w, r)
			return
		}
		seg := strings.Split(strings.TrimPrefix(path, "/api/"), "/")[0]
		perm := "*"
		if AdminOnlyRes[seg] {
			perm = "*"
		} else if p, ok := ResourceWrite[seg]; ok {
			perm = p
		}
		if !m.HasPerm(u, perm) {
			writeErr(w, http.StatusForbidden,
				fmt.Sprintf("无权限：%s（当前角色 %s）", perm, u.Role))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	return r.URL.Query().Get("token")
}

type ctxKey int

const userKey ctxKey = 1

func withUser(r *http.Request, u *model.User) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), userKey, u))
}

// WithUser v4.3.0（M2）：注入已认证用户（内部服务间调用）。
func WithUser(r *http.Request, u *model.User) *http.Request {
	return withUser(r, u)
}

// CurrentUser 从请求上下文取当前用户（nil = 未登录）。
func CurrentUser(r *http.Request) *model.User {
	u, _ := r.Context().Value(userKey).(*model.User)
	return u
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"error":%q}`, msg)
}
