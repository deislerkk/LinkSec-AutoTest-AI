// Package gov 是平台的治理模块：一个决策点裁决受治理动作（能力开关、权限、
// 危险命令、审批），审批通过后直接调用领域函数执行，不经过 HTTP。
//
// 治理不是「注册路由时记得套上的装饰器」：受治理路由在 Router 里注册时
// 同时绑定动作（Action），路由匹配与裁决由 Router.Gate 统一完成。
// Catalog 是唯一的事实来源，治理规则全部是数据。
package gov

import "fmt"

// Action 是一个受治理的动作：一条路由 + 它需要的治理规则。
type Action struct {
	ID           string // 稳定标识（审批单、审计、执行器注册都引用它）
	Display      string // 中文展示名（出现在错误信息与审批单里）
	Capability   string // 能力开关（settings key），空 = 不受开关约束
	Permission   string // 需要的 RBAC 权限，空 = 登录即可
	Approval     bool   // 是否需要人工审批
	CommandField string // 请求体中承载命令的字段名，空 = 不做危险命令检查
}

// 能力开关的中文名（与系统设置页的措辞一致）。
var capabilityNames = map[string]string{
	"c2_enabled":       "C2 框架",
	"webshell_enabled": "WebShell",
	"terminal_enabled": "终端",
}

// Catalog 是平台的高危动作目录。新增高危动作 = 在这里加一条数据 +
// 在路由注册处 Route(pattern, id, handler)；需要审批的动作再注册执行器。
var Catalog = []Action{
	// ── C2 ──────────────────────────────────────────────────────────
	{ID: "c2.session.list", Display: "C2 会话列表", Capability: "c2_enabled"},
	{ID: "c2.session.register", Display: "C2 Beacon 注册", Capability: "c2_enabled", Permission: "c2:write"},
	{ID: "c2.command", Display: "C2 指令下发", Capability: "c2_enabled", Permission: "c2:write", Approval: true, CommandField: "command"},
	{ID: "c2.command.list", Display: "C2 指令列表", Capability: "c2_enabled"},
	{ID: "c2.payload", Display: "Payload 生成", Capability: "c2_enabled", Permission: "c2:write", Approval: true},

	// ── WebShell ────────────────────────────────────────────────────
	{ID: "webshell.list", Display: "WebShell 列表", Capability: "webshell_enabled"},
	{ID: "webshell.add", Display: "WebShell 登记", Capability: "webshell_enabled", Permission: "webshell:write"},
	{ID: "webshell.read", Display: "WebShell 详情", Capability: "webshell_enabled"},
	{ID: "webshell.update", Display: "WebShell 更新", Capability: "webshell_enabled", Permission: "webshell:write"},
	{ID: "webshell.delete", Display: "WebShell 删除", Capability: "webshell_enabled", Permission: "webshell:write"},
	{ID: "webshell.exec", Display: "WebShell 执行", Capability: "webshell_enabled", Permission: "webshell:write", Approval: true, CommandField: "command"},

	// ── 终端 ────────────────────────────────────────────────────────
	{ID: "terminal.exec", Display: "终端命令执行", Capability: "terminal_enabled", Permission: "terminal:write", Approval: true, CommandField: "command"},
	{ID: "terminal.stream", Display: "终端流式执行", Capability: "terminal_enabled", Permission: "terminal:write", Approval: true, CommandField: "command"},

	// ── 技能包 ──────────────────────────────────────────────────────
	{ID: "skill.exec", Display: "技能包执行", Permission: "skill:write", Approval: true},
}

// CapabilityName 返回能力开关的中文名（未知开关回退为 key 本身）。
func CapabilityName(key string) string {
	if name, ok := capabilityNames[key]; ok {
		return name
	}
	return key
}

// CapabilityDisabled 是能力开关关闭时的拒绝理由（对 UI 文案保持稳定）。
func CapabilityDisabled(key string) string {
	return fmt.Sprintf("%s功能已禁用（v3.13 功能收敛，管理员可在系统设置中启用）", CapabilityName(key))
}
