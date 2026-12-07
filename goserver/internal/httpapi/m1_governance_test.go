package httpapi

// M1-1 HTTP 层拒绝路径验收：伪造 X-Approval-Exec 不再放行、审批全生命周期、危险命令 403。
import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"linksec/goserver/internal/rbac"
)

// enableGovSettings 开启审批模式 + 收敛开关（测试用）。
func enableGovSettings(t *testing.T, s *Server) {
	t.Helper()
	rec := internalReq(t, s, "PUT", "/api/settings",
		[]byte(`{"approval_mode":true,"c2_enabled":true,"webshell_enabled":true,"terminal_enabled":true}`))
	if rec.Code != 200 {
		t.Fatalf("开启设置失败：%d %s", rec.Code, rec.Body.String())
	}
}

// TestApprovalBypassRejected 拒绝路径①②：伪造/无匹配 X-Approval-Exec 头一律走审批（202），不执行。
func TestApprovalBypassRejected(t *testing.T) {
	s := newTestServer(t, []string{"echo"})
	enableGovSettings(t, s)
	_, err := s.rbac.CreateUser("zhang.san", "Test@123", "operator", "张三")
	if err != nil {
		t.Fatal(err)
	}
	opToken, _ := s.rbac.Issue("zhang.san")

	// 伪造头（PoC 场景 B）：必须 202 而非 200
	req := httptest.NewRequest("POST", "/api/c2/sessions/b2/command",
		strings.NewReader(`{"command":"id"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Approval-Exec", "NOT-A-REAL-EXEC-KEY")
	req.Header.Set("Authorization", "Bearer "+opToken)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 202 {
		t.Fatalf("伪造头应 202 挂审批，得到 %d：%s", rec.Code, rec.Body.String())
	}
	// 空头正常路径：同样 202 + approval_id
	req = httptest.NewRequest("POST", "/api/c2/sessions/b2/command", strings.NewReader(`{"command":"id"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+opToken)
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 202 {
		t.Fatalf("审批模式应 202，得到 %d：%s", rec.Code, rec.Body.String())
	}
	var d map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &d)
	aid, _ := d["approval_id"].(string)
	if aid == "" {
		t.Fatal("应返回 approval_id")
	}
	// 审批前伪造 key 校验必然失败
	req = httptest.NewRequest("POST", "/api/c2/sessions/b2/command", strings.NewReader(`{"command":"id"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Approval-Exec", aid)
	req.Header.Set("Authorization", "Bearer "+opToken)
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 202 {
		t.Fatalf("未批准单的 aid 不能当 exec key 用，应 202：%d", rec.Code)
	}
}

// TestApprovalFullLifecycle 正路径：operator 提交 → admin 批准 → 直连执行（去 HTTP 回环）→ executed + key 清空。
func TestApprovalFullLifecycle(t *testing.T) {
	s := newTestServer(t, []string{"echo"})
	enableGovSettings(t, s)
	_, _ = s.rbac.CreateUser("zhang.san", "Test@123", "operator", "张三")
	opToken, _ := s.rbac.Issue("zhang.san")
	adminToken, _ := s.rbac.Issue("admin")

	// 登记 beacon 供指令下发
	req := httptest.NewRequest("POST", "/api/c2/sessions", strings.NewReader(`{"host":"web01","os":"Linux"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+opToken)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 201 {
		t.Fatalf("登记 beacon 失败：%d %s", rec.Code, rec.Body.String())
	}
	var b map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &b)
	sid := b["id"].(string)

	// operator 提交高危指令 → 202
	req = httptest.NewRequest("POST", "/api/c2/sessions/"+sid+"/command", strings.NewReader(`{"command":"id"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+opToken)
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 202 {
		t.Fatalf("应 202：%d %s", rec.Code, rec.Body.String())
	}
	var d map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &d)
	aid := d["approval_id"].(string)

	// admin 批准并直连执行
	req = httptest.NewRequest("POST", "/api/approvals/"+aid+"/approve", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("批准失败：%d %s", rec.Code, rec.Body.String())
	}
	var a map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &a)
	if a["status"] != "executed" || a["exec_key"] != nil {
		t.Fatalf("应 executed 且 key 清空：%+v", a)
	}
	// 指令真实入库
	req = httptest.NewRequest("GET", "/api/c2/sessions/"+sid+"/commands", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "id") {
		t.Fatalf("指令应已入库：%d %s", rec.Code, rec.Body.String())
	}
	// 执行后窗口关闭：再次批准/执行被拒
	req = httptest.NewRequest("POST", "/api/approvals/"+aid+"/approve", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("已执行单再批准应 403：%d", rec.Code)
	}
}

// TestGuardDenyPaths 拒绝路径：危险命令 403 / 收敛关闭 403 / operator 审批 403。
func TestGuardDenyPaths(t *testing.T) {
	s := newTestServer(t, []string{"echo"})
	enableGovSettings(t, s)
	_, _ = s.rbac.CreateUser("zhang.san", "Test@123", "operator", "张三")
	opToken, _ := s.rbac.Issue("zhang.san")
	adminToken, _ := s.rbac.Issue("admin")

	// 危险命令（operator，无审批机会 → 403）
	for _, cmd := range []string{"rm -rf /", "mkfs.ext4 /dev/sda1", "find / -delete"} {
		req := httptest.NewRequest("POST", "/api/terminal/exec",
			strings.NewReader(`{"command":"`+cmd+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+opToken)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != 403 {
			t.Fatalf("危险命令 %s 应 403：%d %s", cmd, rec.Code, rec.Body.String())
		}
	}

	// 收敛关闭 → 403
	internalReq(t, s, "PUT", "/api/settings", []byte(`{"c2_enabled":false}`))
	req := httptest.NewRequest("GET", "/api/c2/sessions", nil)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("收敛关闭应 403：%d", rec.Code)
	}

	// operator 不能审批（角色门控 403）
	internalReq(t, s, "PUT", "/api/settings", []byte(`{"c2_enabled":true}`))
	req = httptest.NewRequest("POST", "/api/c2/sessions/b9/command", strings.NewReader(`{"command":"id"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+opToken)
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 202 {
		t.Fatalf("应 202：%d", rec.Code)
	}
	var d map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &d)
	aid := d["approval_id"].(string)
	req = httptest.NewRequest("POST", "/api/approvals/"+aid+"/approve", nil)
	req.Header.Set("Authorization", "Bearer "+opToken)
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), "管理员") {
		t.Fatalf("operator 审批应 403（角色门控）：%d %s", rec.Code, rec.Body.String())
	}
}

var _ = rbac.HashPassword
