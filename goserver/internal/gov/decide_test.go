package gov

import (
	"strings"
	"testing"
)

func TestDecide(t *testing.T) {
	action := Action{
		ID: "terminal.exec", Display: "终端命令执行",
		Permission: "terminal:write", Capability: "terminal_enabled",
		Approval: true, CommandField: "command",
	}
	allow := func(string) bool { return true }
	deny := func(string) bool { return false }
	operator := Actor{Username: "operator", Role: "operator", Permits: allow}
	admin := Actor{Username: "admin", Role: "admin", Permits: allow}
	capOn := map[string]bool{"terminal_enabled": true}

	tests := []struct {
		name     string
		policy   Policy
		actor    Actor
		body     map[string]any
		want     Outcome
		contains string
	}{
		{
			name:     "permission denied",
			policy:   Policy{Capabilities: capOn},
			actor:    Actor{Username: "viewer", Role: "viewer", Permits: deny},
			want:     Deny,
			contains: "无权限",
		},
		{
			name:     "capability disabled",
			policy:   Policy{},
			actor:    operator,
			want:     Deny,
			contains: "已禁用",
		},
		{
			name:     "dangerous command",
			policy:   Policy{Capabilities: capOn},
			actor:    operator,
			body:     map[string]any{"command": "rm -rf /"},
			want:     Deny,
			contains: "危险操作",
		},
		{
			name:   "approval pending",
			policy: Policy{ApprovalMode: true, Capabilities: capOn},
			actor:  operator,
			body:   map[string]any{"command": "echo ok"},
			want:   Pending,
		},
		{
			name:   "approval mode off",
			policy: Policy{Capabilities: capOn},
			actor:  operator,
			body:   map[string]any{"command": "echo ok"},
			want:   Allow,
		},
		{
			name:   "admin bypass",
			policy: Policy{ApprovalMode: true, AdminBypass: true, Capabilities: capOn},
			actor:  admin,
			body:   map[string]any{"command": "echo ok"},
			want:   Allow,
		},
		{
			name:     "admin without bypass still needs approval",
			policy:   Policy{ApprovalMode: true, Capabilities: capOn},
			actor:    admin,
			body:     map[string]any{"command": "echo ok"},
			want:     Pending,
			contains: "",
		},
		{
			name:     "approval cannot waive dangerous command",
			policy:   Policy{ApprovalMode: true, AdminBypass: true, Capabilities: capOn},
			actor:    admin,
			body:     map[string]any{"command": "RM -RF /"},
			want:     Deny,
			contains: "危险操作",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Decide(tt.policy, tt.actor, action, tt.body)
			if got.Outcome != tt.want {
				t.Fatalf("Decide() outcome = %s, want %s (reason %q)", got.Outcome, tt.want, got.Reason)
			}
			if tt.contains != "" && !strings.Contains(got.Reason, tt.contains) {
				t.Errorf("Decide() reason = %q, want substring %q", got.Reason, tt.contains)
			}
			if got.Action.ID != action.ID {
				t.Errorf("Decide() action = %q, want %q", got.Action.ID, action.ID)
			}
		})
	}
}

func TestPolicyEnabledIsSafeForUnknownCapability(t *testing.T) {
	if !(Policy{}).Enabled("") {
		t.Error("empty capability should not be gated")
	}
	if (Policy{}).Enabled("terminal_enabled") {
		t.Error("missing capability should be gated off")
	}
}
