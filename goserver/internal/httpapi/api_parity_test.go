package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
)

// TestUpdateUserRoute 断言 Python 基线的 PUT /api/users/{username} 在 Go 侧
// 仍然可用：改名称/角色/状态/密码后，登录行为随之变化。
func TestUpdateUserRoute(t *testing.T) {
	s, _ := newPersistenceServer(t)
	setGovernanceSettings(t, s, map[string]any{"auth_enabled": false})
	h := s.Handler()

	w := callJSON(t, h, http.MethodPost, "/api/users", "",
		map[string]any{"username": "alice", "password": "alice-pass", "role": "viewer", "name": "Alice"}, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create user = %d %s", w.Code, w.Body.String())
	}

	w = callJSON(t, h, http.MethodPut, "/api/users/alice", "",
		map[string]any{"name": "Alice Chen", "role": "operator", "status": "disabled"}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("update user = %d %s", w.Code, w.Body.String())
	}
	var updated struct {
		Name   string `json:"name"`
		Role   string `json:"role"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Name != "Alice Chen" || updated.Role != "operator" || updated.Status != "disabled" {
		t.Fatalf("updated = %+v", updated)
	}

	if _, _, err := s.rbac.Login("alice", "alice-pass"); err == nil {
		t.Fatal("disabled user still logs in")
	}

	// 重新启用并改密；旧密码失效，新密码可用。
	w = callJSON(t, h, http.MethodPut, "/api/users/alice", "",
		map[string]any{"status": "active", "password": "alice-new-pass"}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("re-enable user = %d %s", w.Code, w.Body.String())
	}
	if _, _, err := s.rbac.Login("alice", "alice-pass"); err == nil {
		t.Fatal("old password still valid after update")
	}
	if _, _, err := s.rbac.Login("alice", "alice-new-pass"); err != nil {
		t.Fatalf("new password rejected: %v", err)
	}
}

// TestPasswordRouteKeepsLegacyAlias 断言 PUT 与 POST 两个改密入口
// 由同一个 handler 处理，避免两套改密语义。
func TestPasswordRouteKeepsLegacyAlias(t *testing.T) {
	s, _ := newPersistenceServer(t)
	setGovernanceSettings(t, s, map[string]any{"auth_enabled": false})
	h := s.Handler()

	for i, method := range []string{http.MethodPut, http.MethodPost} {
		username := fmt.Sprintf("bob%d", i)
		oldPass, newPass := username+"-old-pass", username+"-new-pass"
		callJSON(t, h, http.MethodPost, "/api/users", "",
			map[string]any{"username": username, "password": oldPass, "role": "viewer"}, nil)
		token, _, err := s.rbac.Login(username, oldPass)
		if err != nil {
			t.Fatal(err)
		}
		w := callJSON(t, h, method, "/api/auth/password", token,
			map[string]any{"old_password": oldPass, "new_password": newPass}, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("%s password = %d %s", method, w.Code, w.Body.String())
		}
		if _, _, err := s.rbac.Login(username, newPass); err != nil {
			t.Fatalf("%s password did not take effect: %v", method, err)
		}
	}
}

// TestChainAIAnalyzeRoute 断言攻击链 AI 分析在 Go 侧存在且把结果写回链记录。
func TestChainAIAnalyzeRoute(t *testing.T) {
	s, _ := newPersistenceServer(t)
	setGovernanceSettings(t, s, map[string]any{"auth_enabled": false})
	h := s.Handler()

	w := callJSON(t, h, http.MethodPost, "/api/chains", "",
		map[string]any{"name": "测试链", "steps": []any{map[string]any{"action": "枚举"}}}, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create chain = %d %s", w.Code, w.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	w = callJSON(t, h, http.MethodPost, "/api/chains/"+created.ID+"/ai-analyze", "", nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("ai analyze = %d %s", w.Code, w.Body.String())
	}
	var result struct {
		Success  bool   `json:"success"`
		Analysis string `json:"analysis"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.Success || result.Analysis == "" {
		t.Fatalf("analyze result = %+v", result)
	}
	chain, err := s.cols.chains.Get(created.ID)
	if err != nil || chain["ai_analysis"] == "" {
		t.Fatalf("chain ai_analysis not stored: %+v", chain)
	}
	if s.cols.ledger.Len() != 1 {
		t.Fatalf("token ledger records = %d, want 1", s.cols.ledger.Len())
	}
	// 台账记录必须标注 mock 与估算：分析结论是关键词模板，不是模型实测。
	rec := s.cols.ledger.List()[0]
	if rec["model"] != "mock" || boolOf(rec["estimated"]) != true {
		t.Fatalf("mock 台账不诚实: %+v", rec)
	}
}
