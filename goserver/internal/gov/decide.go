package gov

import "fmt"

// Outcome 是治理裁决的结果。
type Outcome int

const (
	// Allow 放行到领域逻辑。
	Allow Outcome = iota
	// Pending 需要人工审批：请求被改写为审批单。
	Pending
	// Deny 直接拒绝。
	Deny
)

func (o Outcome) String() string {
	switch o {
	case Allow:
		return "allow"
	case Pending:
		return "pending"
	case Deny:
		return "deny"
	}
	return "unknown"
}

// Actor 是发起或批准动作的人。
type Actor struct {
	Username string
	Role     string
	// Permits 判断当前角色是否具备某项权限（由 rbac 适配注入）。
	Permits func(permission string) bool
}

// Can 是空值安全的权限判断。
func (a Actor) Can(permission string) bool {
	return permission == "" || (a.Permits != nil && a.Permits(permission))
}

// Policy 是裁决所需的环境快照：审批模式、管理员豁免、能力开关。
// 每次请求取一次快照，保证同一次裁决看到一致的设置。
type Policy struct {
	ApprovalMode bool
	AdminBypass  bool
	Capabilities map[string]bool
}

// Enabled 是空值安全的能力开关判断。
func (p Policy) Enabled(capability string) bool {
	return capability == "" || p.Capabilities[capability]
}

// Decision 是一次裁决的结论。
type Decision struct {
	Outcome Outcome
	Action  Action
	Reason  string
}

// Decide 是治理的唯一决策函数（纯函数，表驱动测试即可覆盖）。
//
// 裁决顺序与既有语义一致：权限（谁）→ 能力开关（能不能用）→
// 危险命令（输入是否安全）→ 审批（要不要人点头）。
func Decide(p Policy, a Actor, action Action, body map[string]any) Decision {
	deny := func(reason string) Decision {
		return Decision{Outcome: Deny, Action: action, Reason: reason}
	}
	if !a.Can(action.Permission) {
		return deny(fmt.Sprintf("无权限：%s（当前角色 %s）", action.Permission, a.Role))
	}
	if !p.Enabled(action.Capability) {
		return deny(CapabilityDisabled(action.Capability))
	}
	if action.CommandField != "" {
		if reason, bad := DangerousCommand(stringField(body, action.CommandField)); bad {
			return deny(reason)
		}
	}
	if action.Approval && p.ApprovalMode && !(a.Role == "admin" && p.AdminBypass) {
		return Decision{Outcome: Pending, Action: action}
	}
	return Decision{Outcome: Allow, Action: action}
}

func stringField(body map[string]any, key string) string {
	s, _ := body[key].(string)
	return s
}
