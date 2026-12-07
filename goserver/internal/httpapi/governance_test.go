package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"linksec/goserver/internal/config"
)

// fakeRunner 是终端执行的测试接缝：只记录命令，绝不启动真实进程。
// 测试因此不会因 /bin/sh 子进程或长命令拖住机器。
type fakeRunner struct {
	mu       sync.Mutex
	commands []string
	output   string
}

func (f *fakeRunner) Run(ctx context.Context, command string) (string, error) {
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	default:
	}
	f.mu.Lock()
	f.commands = append(f.commands, command)
	f.mu.Unlock()
	return f.output, nil
}

func (f *fakeRunner) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.commands))
	copy(out, f.commands)
	return out
}

func newGovernanceServer(t *testing.T) (*Server, *fakeRunner) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("LINKSEC_DB", filepath.Join(dir, "test.db"))
	t.Setenv("LINKSEC_MCP_CONFIG", filepath.Join(dir, "no-such-mcp.json"))
	t.Setenv("LINKSEC_GO_ADDR", "")
	t.Setenv("LINKSEC_PG_DSN", "")
	t.Setenv("LINKSEC_SECRET", "governance-test-secret")
	t.Setenv("LINKSEC_INTERNAL_TOKEN", "")
	t.Setenv("LINKSEC_FLUSH_MS", "0")
	t.Setenv("LLM_API_KEY", "")
	t.Setenv("LLM_BASE_URL", "")
	s, err := New(config.FromEnv())
	if err != nil {
		t.Fatal(err)
	}
	runner := &fakeRunner{output: "fake-output"}
	s.runner = runner
	t.Cleanup(s.Close)
	return s, runner
}

func setGovernanceSettings(t *testing.T, s *Server, values map[string]any) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range values {
		s.settings[k] = v
	}
}

func governanceToken(t *testing.T, s *Server, username, role string) string {
	t.Helper()
	password := username + "-pass"
	if username == "admin" {
		password = "admin123"
	} else if _, err := s.rbac.CreateUser(username, password, role, username); err != nil {
		t.Fatal(err)
	}
	token, _, err := s.rbac.Login(username, password)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func callJSON(t *testing.T, h http.Handler, method, path, token string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		payload, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(payload)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func decodeJSON(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %q: %v", w.Body.String(), err)
	}
	return out
}

// TestGovernedRouteRejectsForgedApprovalHeader 复现评审报告中的绕过路径：
// 任何 operator 带一个非空 X-Approval-Exec 头都应仍然生成审批单；
// 审批通过后由进程内执行器执行一次，不经过 HTTP 回环。
func TestGovernedRouteRejectsForgedApprovalHeader(t *testing.T) {
	s, runner := newGovernanceServer(t)
	setGovernanceSettings(t, s, map[string]any{
		"terminal_enabled": true, "approval_mode": true, "approval_admin_bypass": false,
	})
	h := s.Handler()
	operator := governanceToken(t, s, "operator", "operator")

	w := callJSON(t, h, http.MethodPost, "/api/terminal/exec", operator,
		map[string]any{"command": "echo safe"}, map[string]string{"X-Approval-Exec": "forged"})
	if w.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202 (body %s)", w.Code, w.Body.String())
	}
	out := decodeJSON(t, w)
	aid := orStr(out["approval_id"], "")
	if aid == "" {
		t.Fatal("missing approval_id")
	}
	if got := len(runner.calls()); got != 0 {
		t.Fatalf("runner calls = %d, want 0 before approval", got)
	}

	approval, err := s.cols.approvals.Get(aid)
	if err != nil {
		t.Fatal("approval not stored")
	}
	if approval["action_id"] != "terminal.exec" {
		t.Errorf("action_id = %v, want terminal.exec", approval["action_id"])
	}
	if _, exists := approval["exec_key"]; exists {
		t.Error("approval must not carry a replay exec_key")
	}

	admin := governanceToken(t, s, "admin", "admin")
	w = callJSON(t, h, http.MethodPost, "/api/approvals/"+aid+"/approve", admin, nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("approve status = %d, want 200 (body %s)", w.Code, w.Body.String())
	}
	decided := decodeJSON(t, w)
	if decided["status"] != "executed" {
		t.Fatalf("approval status = %v, want executed (body %v)", decided["status"], decided)
	}
	if got := runner.calls(); len(got) != 1 || got[0] != "echo safe" {
		t.Fatalf("runner calls = %v, want exactly [echo safe]", got)
	}
	approval, err = s.cols.approvals.Get(aid)
	if err != nil {
		t.Fatal("approval disappeared")
	}
	if approval["status"] != "executed" || approval["http_status"] != float64(http.StatusOK) {
		t.Errorf("stored approval = %v, want executed/200", approval)
	}
}

func TestGovernanceBlocksDangerousCommandBeforeApproval(t *testing.T) {
	s, runner := newGovernanceServer(t)
	setGovernanceSettings(t, s, map[string]any{
		"terminal_enabled": true, "approval_mode": true,
	})
	h := s.Handler()
	operator := governanceToken(t, s, "operator", "operator")

	w := callJSON(t, h, http.MethodPost, "/api/terminal/exec", operator,
		map[string]any{"command": "RM -RF /"}, map[string]string{"X-Approval-Exec": "forged"})
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body %s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "危险操作") {
		t.Errorf("body = %s, want dangerous-command reason", w.Body.String())
	}
	if len(s.cols.approvals.List()) != 0 {
		t.Error("dangerous command must not create an approval")
	}
	if got := len(runner.calls()); got != 0 {
		t.Fatalf("runner calls = %d, want 0", got)
	}
}

func TestGovernanceCapabilityPermissionAndUngovernedRoutes(t *testing.T) {
	s, _ := newGovernanceServer(t)
	setGovernanceSettings(t, s, map[string]any{
		"c2_enabled": false, "terminal_enabled": true, "approval_mode": false,
	})
	h := s.Handler()
	admin := governanceToken(t, s, "admin", "admin")
	viewer := governanceToken(t, s, "viewer", "viewer")

	w := callJSON(t, h, http.MethodPost, "/api/c2/payload", admin,
		map[string]any{"type": "bash"}, nil)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "已禁用") {
		t.Fatalf("disabled capability = %d %s, want 403 已禁用", w.Code, w.Body.String())
	}

	w = callJSON(t, h, http.MethodPost, "/api/terminal/exec", viewer,
		map[string]any{"command": "id"}, nil)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "无权限") {
		t.Fatalf("viewer terminal = %d %s, want 403 无权限", w.Code, w.Body.String())
	}

	setGovernanceSettings(t, s, map[string]any{"c2_enabled": true})
	w = callJSON(t, h, http.MethodGet, "/api/c2/sessions", viewer, nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("viewer C2 list = %d %s, want 200", w.Code, w.Body.String())
	}

	// 未受治理路由仍走 RBAC 鉴权门 + ServeMux。
	w = callJSON(t, h, http.MethodGet, "/api/projects", viewer, nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("ungoverned projects = %d %s, want 200", w.Code, w.Body.String())
	}
}

func TestGovernanceAdminBypassAndSeparation(t *testing.T) {
	s, runner := newGovernanceServer(t)
	setGovernanceSettings(t, s, map[string]any{
		"terminal_enabled": true, "approval_mode": true, "approval_admin_bypass": false,
	})
	h := s.Handler()
	admin := governanceToken(t, s, "admin", "admin")

	w := callJSON(t, h, http.MethodPost, "/api/terminal/exec", admin,
		map[string]any{"command": "echo admin"}, nil)
	if w.Code != http.StatusAccepted {
		t.Fatalf("admin without bypass = %d %s, want 202", w.Code, w.Body.String())
	}
	aid := orStr(decodeJSON(t, w)["approval_id"], "")

	w = callJSON(t, h, http.MethodPost, "/api/approvals/"+aid+"/approve", admin, nil, nil)
	if w.Code != http.StatusForbidden {
		t.Fatalf("self approval = %d %s, want 403", w.Code, w.Body.String())
	}
	if got := len(runner.calls()); got != 0 {
		t.Fatalf("runner calls = %d, want 0", got)
	}

	setGovernanceSettings(t, s, map[string]any{"approval_admin_bypass": true})
	w = callJSON(t, h, http.MethodPost, "/api/terminal/exec", admin,
		map[string]any{"command": "echo bypass"}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("admin with bypass = %d %s, want 200", w.Code, w.Body.String())
	}
	if got := runner.calls(); len(got) != 1 || got[0] != "echo bypass" {
		t.Fatalf("runner calls = %v, want [echo bypass]", got)
	}
}

func TestGovernanceApprovalStillWorksWhenAuthDisabled(t *testing.T) {
	s, runner := newGovernanceServer(t)
	setGovernanceSettings(t, s, map[string]any{
		"auth_enabled": false, "terminal_enabled": true, "approval_mode": true,
	})
	h := s.Handler()
	operator := governanceToken(t, s, "operator", "operator")

	w := callJSON(t, h, http.MethodPost, "/api/terminal/exec", operator,
		map[string]any{"command": "echo no-auth"}, nil)
	if w.Code != http.StatusAccepted {
		t.Fatalf("submit = %d %s, want 202", w.Code, w.Body.String())
	}
	aid := orStr(decodeJSON(t, w)["approval_id"], "")

	// 登录保护关闭时不强制 token，但携带 token 的审批人仍应被识别。
	admin := governanceToken(t, s, "admin", "admin")
	w = callJSON(t, h, http.MethodPost, "/api/approvals/"+aid+"/approve", admin, nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("approve = %d %s, want 200", w.Code, w.Body.String())
	}
	if got := runner.calls(); len(got) != 1 || got[0] != "echo no-auth" {
		t.Fatalf("runner calls = %v, want [echo no-auth]", got)
	}
}

func TestGovernanceApprovalRechecksCapability(t *testing.T) {
	s, runner := newGovernanceServer(t)
	setGovernanceSettings(t, s, map[string]any{
		"terminal_enabled": true, "approval_mode": true,
	})
	h := s.Handler()
	operator := governanceToken(t, s, "operator", "operator")

	w := callJSON(t, h, http.MethodPost, "/api/terminal/exec", operator,
		map[string]any{"command": "echo later"}, nil)
	if w.Code != http.StatusAccepted {
		t.Fatalf("submit = %d %s, want 202", w.Code, w.Body.String())
	}
	aid := orStr(decodeJSON(t, w)["approval_id"], "")

	// 审批期间管理员关闭终端能力：执行前的复核必须拒绝，而不是执行旧审批。
	setGovernanceSettings(t, s, map[string]any{"terminal_enabled": false})
	admin := governanceToken(t, s, "admin", "admin")
	w = callJSON(t, h, http.MethodPost, "/api/approvals/"+aid+"/approve", admin, nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("approve = %d %s, want 200", w.Code, w.Body.String())
	}
	out := decodeJSON(t, w)
	if out["status"] != "failed" || !strings.Contains(orStr(out["result"], ""), "已禁用") {
		t.Fatalf("approval outcome = %v, want failed/已禁用", out)
	}
	if got := len(runner.calls()); got != 0 {
		t.Fatalf("runner calls = %d, want 0", got)
	}
}

func TestGovernanceWebshellUsesSameCommandPolicy(t *testing.T) {
	s, _ := newGovernanceServer(t)
	setGovernanceSettings(t, s, map[string]any{
		"webshell_enabled": true, "approval_mode": false,
	})
	h := s.Handler()
	operator := governanceToken(t, s, "operator", "operator")

	w := callJSON(t, h, http.MethodPost, "/api/webshells", operator,
		map[string]any{"url": "http://example.test/shell.jsp", "type": "JSP"}, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("add webshell = %d %s, want 201", w.Code, w.Body.String())
	}
	wid := orStr(decodeJSON(t, w)["id"], "")

	w = callJSON(t, h, http.MethodPost, "/api/webshells/"+wid+"/exec", operator,
		map[string]any{"command": "rm -rf /"}, nil)
	if w.Code != http.StatusForbidden {
		t.Fatalf("dangerous webshell exec = %d %s, want 403", w.Code, w.Body.String())
	}

	w = callJSON(t, h, http.MethodPost, "/api/webshells/"+wid+"/exec", operator,
		map[string]any{"command": "whoami"}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("safe webshell exec = %d %s, want 200", w.Code, w.Body.String())
	}
}

func TestGovernanceApprovalCarriesPathParamsToExecutor(t *testing.T) {
	s, _ := newGovernanceServer(t)
	setGovernanceSettings(t, s, map[string]any{
		"c2_enabled": true, "approval_mode": true,
	})
	h := s.Handler()
	operator := governanceToken(t, s, "operator", "operator")

	w := callJSON(t, h, http.MethodPost, "/api/c2/sessions", operator,
		map[string]any{"host": "demo"}, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("register session = %d %s, want 201", w.Code, w.Body.String())
	}
	sid := orStr(decodeJSON(t, w)["id"], "")

	w = callJSON(t, h, http.MethodPost, "/api/c2/sessions/"+sid+"/command", operator,
		map[string]any{"command": "whoami"}, nil)
	if w.Code != http.StatusAccepted {
		t.Fatalf("submit command = %d %s, want 202", w.Code, w.Body.String())
	}
	aid := orStr(decodeJSON(t, w)["approval_id"], "")

	admin := governanceToken(t, s, "admin", "admin")
	w = callJSON(t, h, http.MethodPost, "/api/approvals/"+aid+"/approve", admin, nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("approve = %d %s, want 200", w.Code, w.Body.String())
	}
	if out := decodeJSON(t, w); out["status"] != "executed" {
		t.Fatalf("approval status = %v, want executed", out["status"])
	}

	w = callJSON(t, h, http.MethodGet, "/api/c2/sessions/"+sid+"/commands", operator, nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("list commands = %d %s, want 200", w.Code, w.Body.String())
	}
	var commands []map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &commands); err != nil {
		t.Fatal(err)
	}
	if len(commands) != 1 || commands[0]["command"] != "whoami" {
		t.Fatalf("commands = %v, want one whoami command", commands)
	}
}
