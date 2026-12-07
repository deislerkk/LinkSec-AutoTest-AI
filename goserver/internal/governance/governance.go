// Package governance 治理门控：把「能不能执行」从路由装饰器收敛到一个决策模块（M1-1，ADR-001）。
//
// 决策链（Decide）：
//   RBAC（权限/登录）→ 功能收敛开关（converge）→ 危险命令拦截 → 高危动作人机审批
//
// 审批生命周期：pending →(Approve)→ executing(+exec_key) →(Execute)→ executed/failed（exec_key 一次性，执行后清空）。
// 回放执行不经 HTTP 层：Execute 直接调用注册的领域函数 ExecFn。
package governance

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"linksec/goserver/internal/model"
)

// Decision 治理决策。
type Decision int

const (
	DecisionAllow   Decision = iota // 放行
	DecisionPending                 // 生成审批单，挂起
	DecisionDeny                    // 拒绝（RBAC/能力开关/危险命令）
)

// Action 高危动作声明（模块内部数据表，非散在注册处的装饰器）。
type Action struct {
	Key     string // 能力开关键：c2_enabled/webshell_enabled/terminal_enabled/skill_exec
	Display string // 审批单展示名
	Risk    bool   // 是否需人机审批
	Perm    string // RBAC 权限（空 = 仅要求登录）
}

// Result 领域函数执行结果。
type Result struct {
	OK   bool
	Code int
	Body any
}

// ExecFn 领域执行函数（回放与直接执行共用同一入口）。
type ExecFn func(ctx context.Context, input json.RawMessage, actor *model.User) (Result, error)

// Option Policy 配置项。
type Option func(*Policy)

// ApprovalStore 审批单存储接缝（HTTP 层用 kvUnit 适配）。
type ApprovalStore interface {
	Get(id string) (map[string]any, bool)
	Put(id string, v map[string]any)
}

// Policy 治理策略模块。
type Policy struct {
	mu           sync.Mutex
	actions      map[string]Action
	execFns      map[string]ExecFn
	dangerCmds   map[string]bool // 基名黑名单（合并 Python 20+ 与 Go 7 条子串语义）
	dangerSub    []string        // 子串/模式规则
	approvalMode func() bool
	adminBypass  func() bool
	converge     func(key string) bool
	rbacCheck    func(actor *model.User, actionKey string) bool
	approvals    ApprovalStore
}

// ── 配置项 ─────────────────────────────────────────────────────────
func WithApprovalMode(f func() bool) Option { return func(p *Policy) { p.approvalMode = f } }
func WithAdminBypass(f func() bool) Option  { return func(p *Policy) { p.adminBypass = f } }
func WithConverge(f func(key string) bool) Option {
	return func(p *Policy) { p.converge = f }
}
func WithRBACCheck(f func(actor *model.User, actionKey string) bool) Option {
	return func(p *Policy) { p.rbacCheck = f }
}
func WithApprovalStore(s ApprovalStore) Option { return func(p *Policy) { p.approvals = s } }

// New 默认保守：审批关、admin 不免审、能力全关、RBAC 全拒（默认拒绝语义）。
func New(opts ...Option) *Policy {
	p := &Policy{
		actions:      map[string]Action{},
		execFns:      map[string]ExecFn{},
		dangerCmds:   defaultDangerCmds(),
		dangerSub:    defaultDangerPatterns(),
		approvals:    &memoryApprovals{m: map[string]map[string]any{}},
		approvalMode: func() bool { return false },
		adminBypass:  func() bool { return false },
		converge:     func(string) bool { return false },
		rbacCheck:    func(*model.User, string) bool { return false },
	}
	for _, o := range opts {
		o(p)
	}
	return p
}

// Register 注册高危动作与其领域函数。
func (p *Policy) Register(action Action, fn ExecFn) {
	p.actions[action.Key] = action
	p.execFns[action.Key] = fn
}

// Action 查询动作声明（未知动作返回 ok=false）。
func (p *Policy) Action(key string) (Action, bool) {
	a, ok := p.actions[key]
	return a, ok
}

// ── 决策 ─────────────────────────────────────────────────────────
// Decide 四段门：RBAC → converge → dangerousCmd → approval。
// 返回 (决策, 拒绝原因/审批单 id, error)。error 仅用于内部故障（存储失败等）。
func (p *Policy) Decide(ctx context.Context, actionKey string, actor *model.User, input json.RawMessage) (Decision, string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	action, ok := p.actions[actionKey]
	if !ok {
		return DecisionDeny, "未注册的治理动作：" + actionKey, nil
	}

	// 1) RBAC（默认拒绝）
	if actor == nil {
		return DecisionDeny, "未登录或会话已过期", nil
	}
	if !p.rbacCheck(actor, actionKey) {
		return DecisionDeny, fmt.Sprintf("无权限执行 %s（当前角色 %s）", action.Display, actor.Role), nil
	}

	// 2) 功能收敛开关
	if !p.converge(action.Key) {
		return DecisionDeny, fmt.Sprintf("%s功能已禁用（功能收敛，管理员可在系统设置中启用）", action.Display), nil
	}

	// 3) 危险命令拦截（对带 command 字段的输入）
	if cmd := extractCommand(input); cmd != "" {
		if msg, bad := p.dangerousCmd(cmd); bad {
			return DecisionDeny, msg, nil
		}
	}

	// 4) 高危动作人机审批
	if action.Risk && p.approvalMode() && !(actor.Role == "admin" && p.adminBypass()) {
		aid := newID()
		p.approvals.Put(aid, map[string]any{
			"id": aid, "action_key": actionKey, "display": action.Display,
			"requester": actor.Username, "status": "pending",
			"json_body": cloneRaw(input), "created_at": nowISO(),
			"decided_by": nil, "result": nil,
		})
		return DecisionPending, aid, nil
	}
	return DecisionAllow, "", nil
}

// Run 直接执行领域函数（Guard 放行后的路径；审批回放也复用同一 ExecFn）。
func (p *Policy) Run(ctx context.Context, actionKey string, input json.RawMessage, actor *model.User) (Result, error) {
	p.mu.Lock()
	fn, ok := p.execFns[actionKey]
	p.mu.Unlock()
	if !ok {
		return Result{}, fmt.Errorf("未注册的执行函数：%s", actionKey)
	}
	return fn(ctx, input, actor)
}

// ── 审批生命周期 ─────────────────────────────────────────────────
// Approve 批准：admin-only + 职责分离 + pending → executing + 一次性 exec_key。
func (p *Policy) Approve(approvalID string, actor *model.User) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	a, ok := p.approvals.Get(approvalID)
	if !ok {
		return fmt.Errorf("审批单不存在")
	}
	if actor == nil {
		return fmt.Errorf("未登录")
	}
	if actor.Role != "admin" {
		return fmt.Errorf("仅管理员可审批高危操作（角色门控）")
	}
	if orStr(a["requester"], "") == actor.Username {
		return fmt.Errorf("不能审批自己提交的申请（职责分离）")
	}
	if a["status"] != "pending" {
		return fmt.Errorf("审批单已处理")
	}
	a["status"] = "executing"
	a["decided_by"] = actor.Username
	a["decided_at"] = nowISO()
	a["exec_key"] = newID() + newID()
	p.approvals.Put(approvalID, a)
	return nil
}

// Deny 驳回：admin-only + 职责分离 + pending → denied。
func (p *Policy) Deny(approvalID string, actor *model.User) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	a, ok := p.approvals.Get(approvalID)
	if !ok {
		return fmt.Errorf("审批单不存在")
	}
	if actor == nil {
		return fmt.Errorf("未登录")
	}
	if actor.Role != "admin" {
		return fmt.Errorf("仅管理员可审批高危操作（角色门控）")
	}
	if orStr(a["requester"], "") == actor.Username {
		return fmt.Errorf("不能审批自己提交的申请（职责分离）")
	}
	if a["status"] != "pending" {
		return fmt.Errorf("审批单已处理")
	}
	a["status"] = "denied"
	a["decided_by"] = actor.Username
	a["decided_at"] = nowISO()
	p.approvals.Put(approvalID, a)
	return nil
}

// Execute 回放执行：必须处于 executing 且 exec_key 匹配（可选）；执行后回写 executed/failed 并清空 key。
// 直接调用领域函数，不经 HTTP 层（M1-1 任务 1.6）。
func (p *Policy) Execute(ctx context.Context, approvalID string, actor *model.User, execKey string) (Result, error) {
	p.mu.Lock()
	a, ok := p.approvals.Get(approvalID)
	if !ok {
		p.mu.Unlock()
		return Result{}, fmt.Errorf("审批单不存在")
	}
	if a["status"] != "executing" {
		p.mu.Unlock()
		return Result{}, fmt.Errorf("审批单不在执行窗口（status=%v）", a["status"])
	}
	if execKey != "" && orStr(a["exec_key"], "") != execKey {
		p.mu.Unlock()
		return Result{}, fmt.Errorf("exec_key 不匹配（一次性凭证校验失败）")
	}
	actionKey := orStr(a["action_key"], "")
	fn, ok := p.execFns[actionKey]
	input := cloneRaw(toRaw(a["json_body"]))
	p.mu.Unlock()
	if !ok {
		p.finishApproval(approvalID, "failed", "未注册的执行函数："+actionKey, 500, nil)
		return Result{}, fmt.Errorf("未注册的执行函数：%s", actionKey)
	}
	res, err := fn(ctx, input, actor)
	if err != nil || !res.OK {
		p.finishApproval(approvalID, "failed", "执行失败", res.Code, res.Body)
		return res, err
	}
	p.finishApproval(approvalID, "executed", "executed", res.Code, res.Body)
	return res, nil
}

func (p *Policy) finishApproval(id, status, result string, code int, body any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	a, ok := p.approvals.Get(id)
	if !ok {
		return
	}
	a["status"] = status
	a["result"] = result
	a["http_status"] = code
	if body != nil {
		a["result_body"] = body
	}
	a["exec_key"] = nil // 一次性凭证：执行后立即失效
	a["finished_at"] = nowISO()
	p.approvals.Put(id, a)
}

// ValidateExecKey X-Approval-Exec 头精确匹配校验：
// 仅当存在 executing 状态且 exec_key 完全相等的审批单时返回 true；否则 false（伪造头被忽略，走正常判定）。
func (p *Policy) ValidateExecKey(key string) bool {
	if key == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, a := range p.approvalsSnapshot() {
		if a["status"] == "executing" && orStr(a["exec_key"], "") == key {
			return true
		}
	}
	return false
}

// Approval 读取审批单（HTTP 层展示用）。
func (p *Policy) Approval(id string) (map[string]any, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	a, ok := p.approvals.Get(id)
	if !ok {
		return nil, false
	}
	cp := map[string]any{}
	for k, v := range a {
		cp[k] = v
	}
	return cp, true
}

// AllApprovals 全部审批单快照（HTTP 层列表用，按创建时间倒序）。
func (p *Policy) AllApprovals() []map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.approvalsSnapshot()
	sort.SliceStable(out, func(i, j int) bool {
		return orStr(out[i]["created_at"], "") > orStr(out[j]["created_at"], "")
	})
	return out
}

func (p *Policy) approvalsSnapshot() []map[string]any {
	// 需要 store 枚举接口；内存实现直接持有 map
	if ma, ok := p.approvals.(*memoryApprovals); ok {
		out := make([]map[string]any, 0, len(ma.m))
		for _, v := range ma.m {
			cp := map[string]any{}
			for k, vv := range v {
				cp[k] = vv
			}
			out = append(out, cp)
		}
		return out
	}
	// 枚举型存储：由 Option 注入时实现 ListApprovals 能力
	if ls, ok := p.approvals.(interface{ All() []map[string]any }); ok {
		return ls.All()
	}
	return nil
}

// ── 危险命令（合并 Python 20+ 基名黑名单 + Go 7 条子串 + 模式规则）───
func defaultDangerCmds() map[string]bool {
	return map[string]bool{
		"rm": true, "mkfs": true, "mkfs.ext4": true, "mkfs.ext3": true, "mkfs.xfs": true,
		"mkfs.btrfs": true, "mke2fs": true, "dd": true, "shred": true, "truncate": true,
		"chattr": true, "lsattr": true, "shutdown": true, "reboot": true, "poweroff": true,
		"halt": true, "format": true, "fdisk": true, "parted": true, "wipefs": true,
		"chmod": true, "chown": true, "chgrp": true,
	}
}

func defaultDangerPatterns() []string {
	return []string{
		"> /dev/sd", "> /dev/hd", "> /dev/nvme", ">> /dev/sd", ">> /dev/nvme",
		"of=/dev/sd", "of=/dev/hd", "of=/dev/nvme",
		"rm -rf /", "rm -rf /*", "rm -fr /", "rm -rf ~",
		"cp /dev/zero", "mv / ", "mv /etc", "mv /root",
		"shutil.rmtree", "os.system('rm", `os.system("rm`,
		"/etc/passwd", "/etc/shadow", "/etc/sudoers",
		":(){:|:&};:", "chmod -r 777 /",
	}
}

// dangerousCmd 危险命令判定：基名黑名单 + 模式规则（对齐 Python _dangerous_cmd 语义）。
func (p *Policy) dangerousCmd(cmd string) (string, bool) {
	low := cmd
	base := ""
	if i := strings.IndexAny(cmd, " \t"); i > 0 {
		base = cmd[:i]
	} else {
		base = cmd
	}
	if j := strings.LastIndexAny(base, "/\\"); j >= 0 {
		base = base[j+1:]
	}
	if p.dangerCmds[base] {
		return "命令包含危险操作（" + base + "），已拦截", true
	}
	for _, pat := range p.dangerSub {
		if strings.Contains(low, pat) {
			return "命令包含危险操作，已拦截", true
		}
	}
	if strings.Contains(low, "find ") && strings.Contains(low, "-delete") {
		return "命令包含危险操作，已拦截", true
	}
	if strings.Contains(low, "rmtree") {
		return "命令包含危险操作，已拦截", true
	}
	// 破坏性写目标（覆盖/截断关键系统文件）
	if (strings.Contains(low, ">") || strings.Contains(low, ">>")) &&
		(strings.Contains(low, "/etc/passwd") || strings.Contains(low, "/etc/shadow") ||
			strings.Contains(low, "/etc/sudoers") || strings.Contains(low, "/dev/sd") ||
			strings.Contains(low, "/dev/nvme")) {
		return "命令包含危险操作，已拦截", true
	}
	// 内联解释器执行破坏性删除
	if strings.Contains(low, "os.system('rm") || strings.Contains(low, `os.system("rm`) ||
		strings.Contains(low, `subprocess.run(["rm`) {
		return "命令包含危险操作，已拦截", true
	}
	return "", false
}

// extractCommand 从输入 JSON 提取 command 字段（危险命令判定用）。
func extractCommand(input json.RawMessage) string {
	if len(input) == 0 {
		return ""
	}
	var d struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal(input, &d); err != nil {
		return ""
	}
	return d.Command
}

// ── 工具函数 ─────────────────────────────────────────────────────
func cloneRaw(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage("{}")
	}
	cp := make(json.RawMessage, len(raw))
	copy(cp, raw)
	return cp
}

// toRaw 兼容 kvUnit 反序列化后 json_body 可能为 string/map 的形态。
func toRaw(v any) json.RawMessage {
	switch t := v.(type) {
	case json.RawMessage:
		return t
	case string:
		return json.RawMessage(t)
	case nil:
		return json.RawMessage("{}")
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return json.RawMessage("{}")
		}
		return b
	}
}

func orStr(v any, fallback string) string {
	if s, ok := v.(string); ok && s != "" {
		return s
	}
	return fallback
}

func newID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func nowISO() string { return time.Now().Format("2006-01-02T15:04:05") }

type memoryApprovals struct {
	m map[string]map[string]any
}

func (s *memoryApprovals) Get(id string) (map[string]any, bool) { v, ok := s.m[id]; return v, ok }
func (s *memoryApprovals) Put(id string, v map[string]any)       { s.m[id] = v }
