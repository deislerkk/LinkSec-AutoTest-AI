package httpapi

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// TestRecordHTTPFieldPolicy 断言字段策略在 HTTP 层生效：
// 客户端不能改 id / created_at，写回只产生「记录 + 审计」两条写盘。
func TestRecordHTTPFieldPolicy(t *testing.T) {
	s, backend := newPersistenceServer(t)
	setGovernanceSettings(t, s, map[string]any{"auth_enabled": false})
	h := s.Handler()

	w := callJSON(t, h, http.MethodPost, "/api/knowledge", "", map[string]any{
		"title": "字段策略", "id": "client-id",
		"created_at": "2000-01-01T00:00:00", "updated_at": "2000-01-01T00:00:00",
	}, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create knowledge = %d %s", w.Code, w.Body.String())
	}
	created := decodeJSON(t, w)
	id := orStr(created["id"], "")
	if id == "" || id == "client-id" {
		t.Fatalf("id = %q, want module-assigned id", id)
	}
	if created["created_at"] == "2000-01-01T00:00:00" {
		t.Fatalf("client-chosen created_at was stored: %v", created["created_at"])
	}

	backend.resetWrites()
	w = callJSON(t, h, http.MethodPut, "/api/knowledge/"+id, "", map[string]any{
		"title": "改过", "id": "hijack", "created_at": "2000-01-01T00:00:00",
	}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("update knowledge = %d %s", w.Code, w.Body.String())
	}
	updated := decodeJSON(t, w)
	if updated["id"] != id || updated["created_at"] != created["created_at"] {
		t.Fatalf("reserved fields changed through PUT: %v", updated)
	}
	if updated["title"] != "改过" {
		t.Fatalf("writable field not merged: %v", updated["title"])
	}

	// 一次更新只写该记录；知识没有声明更新审计事件，因此不产生额外写盘。
	writes := backend.writeList()
	if len(writes) != 1 || !strings.HasPrefix(writes[0], "put knowledge/") {
		t.Fatalf("writes = %v, want only the updated knowledge record", writes)
	}
}

// TestAssetLinkVulnConcurrentRequestsKeepEveryLink 复现重构前的丢字段问题：
// 并发「读 → 改 map → 写回」会互相覆盖，记录集合的 Mutate 必须把它们串行化。
// 20 个请求对测试机是轻量的；断言全部链接都在，不依赖执行顺序。
func TestAssetLinkVulnConcurrentRequestsKeepEveryLink(t *testing.T) {
	s, _ := newPersistenceServer(t)
	setGovernanceSettings(t, s, map[string]any{"auth_enabled": false})
	h := s.Handler()

	w := callJSON(t, h, http.MethodPost, "/api/assets", "",
		map[string]any{"type": "host", "value": "10.0.0.1"}, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create asset = %d %s", w.Code, w.Body.String())
	}
	aid := orStr(decodeJSON(t, w)["id"], "")

	const links = 20
	var wg sync.WaitGroup
	for i := 0; i < links; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			w := callJSON(t, h, http.MethodPost, "/api/assets/"+aid+"/link-vuln", "",
				map[string]any{"vuln_id": fmt.Sprintf("v%02d", n)}, nil)
			if w.Code != http.StatusOK {
				t.Errorf("link vuln = %d %s", w.Code, w.Body.String())
			}
		}(i)
	}
	wg.Wait()

	w = callJSON(t, h, http.MethodGet, "/api/assets/"+aid, "", nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("get asset = %d %s", w.Code, w.Body.String())
	}
	ids, _ := decodeJSON(t, w)["vuln_ids"].([]any)
	if len(ids) != links {
		t.Fatalf("vuln_ids = %d, want %d (lost updates)", len(ids), links)
	}
}

// TestDeleteMissingRecordIsNotFound 断言统一的 DELETE 语义。
func TestDeleteMissingRecordIsNotFound(t *testing.T) {
	s, _ := newPersistenceServer(t)
	setGovernanceSettings(t, s, map[string]any{"auth_enabled": false})
	h := s.Handler()

	w := callJSON(t, h, http.MethodDelete, "/api/knowledge/does-not-exist", "", nil, nil)
	if w.Code != http.StatusNotFound {
		t.Fatalf("delete missing = %d, want 404 (body %s)", w.Code, w.Body.String())
	}
}
