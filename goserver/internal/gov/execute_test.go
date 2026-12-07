package gov

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func newTestGovernor(t *testing.T, actions []Action, policy func() Policy, run Executor) *Governor {
	t.Helper()
	g := New(Config{
		Actions: actions,
		Policy:  policy,
		Actor: func(*http.Request) (Actor, bool) {
			return Actor{Username: "tester", Role: "operator", Permits: func(string) bool { return true }}, true
		},
		Open: func(ApprovalRequest) (string, error) { return "approval-1", nil },
	})
	if run != nil {
		g.Register(actions[0].ID, run)
	}
	return g
}

func TestExecuteCallsDomainExecutorDirectly(t *testing.T) {
	calls := 0
	g := newTestGovernor(t, []Action{{
		ID: "terminal.exec", Capability: "terminal_enabled",
	}}, func() Policy {
		return Policy{Capabilities: map[string]bool{"terminal_enabled": true}}
	}, func(_ context.Context, in Input) (any, error) {
		calls++
		return in.Body["command"], nil
	})

	out, err := g.Execute(context.Background(), "terminal.exec", Input{
		Body:  map[string]any{"command": "id"},
		Actor: Actor{Username: "operator", Role: "operator", Permits: func(string) bool { return true }},
	})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if calls != 1 {
		t.Fatalf("executor calls = %d, want 1", calls)
	}
	if out != "id" {
		t.Fatalf("Execute() = %v, want id", out)
	}
}

func TestExecuteRechecksPolicyBeforeRunning(t *testing.T) {
	calls := 0
	g := newTestGovernor(t, []Action{{
		ID: "terminal.exec", Capability: "terminal_enabled", CommandField: "command",
	}}, func() Policy {
		return Policy{Capabilities: map[string]bool{"terminal_enabled": false}}
	}, func(context.Context, Input) (any, error) {
		calls++
		return nil, nil
	})

	_, err := g.Execute(context.Background(), "terminal.exec", Input{
		Body:  map[string]any{"command": "id"},
		Actor: Actor{Username: "operator", Role: "operator", Permits: func(string) bool { return true }},
	})
	if err == nil || !IsDenied(err) {
		t.Fatalf("Execute() error = %v, want governance denial", err)
	}
	if calls != 0 {
		t.Fatalf("executor calls = %d, want 0", calls)
	}
}

func TestExecuteRefusesActionThatStillNeedsApproval(t *testing.T) {
	calls := 0
	action := Action{ID: "terminal.exec", Capability: "terminal_enabled", Approval: true}
	policy := func() Policy {
		return Policy{ApprovalMode: true, Capabilities: map[string]bool{"terminal_enabled": true}}
	}
	run := func(context.Context, Input) (any, error) {
		calls++
		return "ok", nil
	}
	g := newTestGovernor(t, []Action{action}, policy, run)
	actor := Actor{Username: "operator", Role: "operator", Permits: func(string) bool { return true }}

	_, err := g.Execute(context.Background(), action.ID, Input{Body: map[string]any{}, Actor: actor})
	var pending *ErrApprovalRequired
	if !errors.As(err, &pending) {
		t.Fatalf("Execute() error = %v, want ErrApprovalRequired", err)
	}
	if calls != 0 {
		t.Fatalf("executor calls = %d, want 0", calls)
	}

	if _, err := g.ExecuteApproved(context.Background(), action.ID, Input{Body: map[string]any{}, Actor: actor}); err != nil {
		t.Fatalf("ExecuteApproved() error = %v", err)
	}
	if calls != 1 {
		t.Fatalf("executor calls = %d, want 1", calls)
	}
}

func TestExecuteRejectsDangerousCommandBeforeExecutor(t *testing.T) {
	calls := 0
	g := newTestGovernor(t, []Action{{
		ID: "terminal.exec", CommandField: "command",
	}}, func() Policy { return Policy{} }, func(context.Context, Input) (any, error) {
		calls++
		return nil, nil
	})

	_, err := g.Execute(context.Background(), "terminal.exec", Input{
		Body:  map[string]any{"command": "rm -rf /"},
		Actor: Actor{Username: "operator", Role: "operator", Permits: func(string) bool { return true }},
	})
	if err == nil || !IsDenied(err) {
		t.Fatalf("Execute() error = %v, want dangerous-command denial", err)
	}
	if !strings.Contains(err.Error(), "危险操作") {
		t.Fatalf("Execute() error = %q, want dangerous-command reason", err)
	}
	if calls != 0 {
		t.Fatalf("executor calls = %d, want 0", calls)
	}
}

func TestExecuteUnknownActionAndMissingExecutor(t *testing.T) {
	g := newTestGovernor(t, []Action{{ID: "known"}}, func() Policy { return Policy{} }, nil)

	if _, err := g.Execute(context.Background(), "missing", Input{}); err == nil {
		t.Fatal("Execute() unknown action should fail")
	}
	if _, err := g.Execute(context.Background(), "known", Input{
		Actor: Actor{Permits: func(string) bool { return true }},
	}); err == nil || !strings.Contains(err.Error(), "未注册执行器") {
		t.Fatalf("Execute() error = %v, want missing executor", err)
	}
}

func TestNewRejectsDuplicateAndUnknownRegistrations(t *testing.T) {
	mustPanic := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Errorf("%s should panic", name)
			}
		}()
		fn()
	}
	noPolicy := func() Policy { return Policy{} }
	noActor := func(*http.Request) (Actor, bool) { return Actor{}, false }
	noOpen := func(ApprovalRequest) (string, error) { return "", nil }
	mustPanic("duplicate action", func() {
		New(Config{
			Actions: []Action{{ID: "dup"}, {ID: "dup"}},
			Policy:  noPolicy, Actor: noActor, Open: noOpen,
		})
	})
	g := New(Config{
		Actions: []Action{{ID: "known"}},
		Policy:  noPolicy, Actor: noActor, Open: noOpen,
	})
	mustPanic("unknown executor", func() {
		g.Register("missing", func(context.Context, Input) (any, error) { return nil, nil })
	})
	mustPanic("invalid route", func() {
		g.Router().Route("/api/no-method", "known", func(http.ResponseWriter, *http.Request) {})
	})
	mustPanic("route binds unknown action", func() {
		g.Router().Route("POST /api/x", "missing", func(http.ResponseWriter, *http.Request) {})
	})
}
