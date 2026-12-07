package gov

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type routerFixture struct {
	router  *Router
	opened  []ApprovalRequest
	param   string
	body    map[string]any
	handled bool
}

func newRouterFixture(policy func() Policy, actor func(*http.Request) (Actor, bool)) *routerFixture {
	f := &routerFixture{}
	g := New(Config{
		Actions: []Action{{
			ID: "terminal.exec", Display: "终端命令执行",
			Permission: "terminal:write", Capability: "terminal_enabled",
			Approval: true, CommandField: "command",
		}},
		Policy: policy,
		Actor:  actor,
		Open: func(ar ApprovalRequest) (string, error) {
			f.opened = append(f.opened, ar)
			return "approval-1", nil
		},
		Audit: func(string, string) {},
	})
	f.router = g.Router()
	f.router.Route("POST /api/x/{id}/run", "terminal.exec", func(w http.ResponseWriter, r *http.Request) {
		f.handled = true
		f.param = r.PathValue("id")
		in, _ := InputFrom(r)
		f.body = in.Body
		w.WriteHeader(http.StatusNoContent)
	})
	return f
}

func (f *routerFixture) serve(t *testing.T, method, target string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, target, strings.NewReader(string(payload)))
	req.Header.Set("Content-Type", "application/json")
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})
	w := httptest.NewRecorder()
	f.router.Gate(next).ServeHTTP(w, req)
	return w
}

func TestRouterGateAllowsAndPassesDecodedInput(t *testing.T) {
	f := newRouterFixture(
		func() Policy { return Policy{Capabilities: map[string]bool{"terminal_enabled": true}} },
		func(*http.Request) (Actor, bool) {
			return Actor{Username: "operator", Role: "operator", Permits: func(string) bool { return true }}, true
		},
	)
	w := f.serve(t, http.MethodPost, "/api/x/abc/run", map[string]any{"command": "echo ok"})
	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204 (body %s)", w.Code, w.Body.String())
	}
	if f.param != "abc" {
		t.Errorf("path param = %q, want abc", f.param)
	}
	if f.body["command"] != "echo ok" {
		t.Errorf("handler body = %v, want decoded command", f.body)
	}
}

func TestRouterGateDeniesDangerousCommand(t *testing.T) {
	f := newRouterFixture(
		func() Policy { return Policy{Capabilities: map[string]bool{"terminal_enabled": true}} },
		func(*http.Request) (Actor, bool) {
			return Actor{Username: "operator", Role: "operator", Permits: func(string) bool { return true }}, true
		},
	)
	w := f.serve(t, http.MethodPost, "/api/x/abc/run", map[string]any{"command": "rm -rf /"})
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body %s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "危险操作") {
		t.Errorf("body = %s, want dangerous-command reason", w.Body.String())
	}
	if f.handled {
		t.Error("handler must not run when governance denies")
	}
}

func TestRouterGateConvertsPendingToApproval(t *testing.T) {
	f := newRouterFixture(
		func() Policy {
			return Policy{
				ApprovalMode: true,
				Capabilities: map[string]bool{"terminal_enabled": true},
			}
		},
		func(*http.Request) (Actor, bool) {
			return Actor{Username: "operator", Role: "operator", Permits: func(string) bool { return true }}, true
		},
	)
	w := f.serve(t, http.MethodPost, "/api/x/abc/run", map[string]any{"command": "echo ok"})
	if w.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202 (body %s)", w.Code, w.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["approval_id"] != "approval-1" || out["status"] != "pending" {
		t.Errorf("response = %v, want approval-1/pending", out)
	}
	if f.handled {
		t.Error("handler must not run when approval is pending")
	}
	if len(f.opened) != 1 {
		t.Fatalf("opened approvals = %d, want 1", len(f.opened))
	}
	ar := f.opened[0]
	if ar.Params["id"] != "abc" {
		t.Errorf("approval params = %v, want id=abc", ar.Params)
	}
	if ar.Body["command"] != "echo ok" {
		t.Errorf("approval body = %v, want decoded command", ar.Body)
	}
	if ar.Actor.Username != "operator" {
		t.Errorf("approval actor = %q, want operator", ar.Actor.Username)
	}
}

func TestRouterGateFallsThroughAndRejectsAnonymous(t *testing.T) {
	f := newRouterFixture(
		func() Policy { return Policy{} },
		func(*http.Request) (Actor, bool) { return Actor{}, false },
	)
	req := httptest.NewRequest(http.MethodGet, "/api/other", nil)
	w := httptest.NewRecorder()
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { w.WriteHeader(http.StatusTeapot) })
	f.router.Gate(next).ServeHTTP(w, req)
	if w.Code != http.StatusTeapot {
		t.Fatalf("ungoverned status = %d, want 418", w.Code)
	}

	w = f.serve(t, http.MethodPost, "/api/x/abc/run", map[string]any{"command": "id"})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous governed status = %d, want 401", w.Code)
	}
}

func TestRouterRoutesExposeGovernedAndPlainRoutes(t *testing.T) {
	f := newRouterFixture(
		func() Policy { return Policy{} },
		func(*http.Request) (Actor, bool) { return Actor{}, true },
	)
	f.router.HandleFunc("GET /api/health", func(http.ResponseWriter, *http.Request) {})
	f.router.HandleFunc("GET /api/users/{username}", func(http.ResponseWriter, *http.Request) {})

	routes := f.router.Routes()
	if len(routes) != 3 {
		t.Fatalf("routes = %+v, want 3", routes)
	}
	if routes[0].Method != "GET" || routes[0].Path != "/api/health" || routes[0].Governed {
		t.Fatalf("first route = %+v", routes[0])
	}
	last := routes[len(routes)-1]
	if last.Method != "POST" || last.Path != "/api/x/{id}/run" ||
		!last.Governed || last.Action != "terminal.exec" {
		t.Fatalf("governed route = %+v", last)
	}
}
