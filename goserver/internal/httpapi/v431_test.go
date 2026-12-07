package httpapi

// v4.3.1 回归测试：LLM 配置生效 / 扫描类任务真实执行 / 工具修复接口。
import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// TestLLMConfigFromSettings 系统设置中的 llm_provider 生效（预设 base_url + 默认模型）。
func TestLLMConfigFromSettings(t *testing.T) {
	s := newTestServer(t, []string{"echo"})

	// 通过 PUT /api/settings 保存供应商配置（模拟用户在页面上的操作）
	rec := internalReq(t, s, "PUT", "/api/settings",
		[]byte(`{"llm_provider":"deepseek","llm_api_key":"sk-test","llm_model":""}`))
	if rec.Code != 200 {
		t.Fatalf("PUT /api/settings: %d %s", rec.Code, rec.Body.String())
	}
	cfg := s.llm()
	if cfg == nil {
		t.Fatal("settings 配置了 provider+key，llm() 不应为 nil")
	}
	if cfg.Provider != "deepseek" || cfg.APIKey != "sk-test" {
		t.Fatalf("provider/key 未从 settings 生效: %+v", cfg)
	}
	if cfg.BaseURL != "https://api.deepseek.com/v1" {
		t.Fatalf("deepseek 预设 base_url 未生效: %s", cfg.BaseURL)
	}
	if cfg.Model != "glm-4.6" {
		t.Fatalf("默认模型应为 glm-4.6: %s", cfg.Model)
	}

	// provider=mock → 走模拟回退（nil）
	internalReq(t, s, "PUT", "/api/settings", []byte(`{"llm_provider":"mock"}`))
	if c2 := s.llm(); c2 != nil {
		t.Fatalf("mock provider 应返回 nil（模拟模式）: %+v", c2)
	}
}

// TestCreateTaskScanExecutes v4.3.1：扫描类任务真实执行并回写结果（修复「无结果返回」）。
func TestCreateTaskScanExecutes(t *testing.T) {
	s := newTestServer(t, []string{"echo"})

	// 缺目标 → 直接失败并给出原因
	rec := internalReq(t, s, "POST", "/api/tasks",
		[]byte(`{"name":"t1","type":"scan","params":{}}`))
	if rec.Code != 201 {
		t.Fatalf("POST /api/tasks: %d %s", rec.Code, rec.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created["status"] != "failed" || created["error"] == nil {
		t.Fatalf("缺目标任务应立即失败: %+v", created)
	}

	// 带目标 → 进入 running 后由后台执行回写终态
	rec = internalReq(t, s, "POST", "/api/tasks",
		[]byte(`{"name":"t2","type":"scan","params":{"target":"127.0.0.1"}}`))
	if rec.Code != 201 {
		t.Fatalf("POST /api/tasks: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created["status"] != "running" {
		t.Fatalf("带目标任务应立即 running: %+v", created)
	}
	tid := created["id"].(string)

	// 轮询任务直至终态（沙箱无 Kali 工具 → failed 属预期；关键是任务必须有结果）
	var final map[string]any
	for i := 0; i < 60; i++ {
		time.Sleep(500 * time.Millisecond)
		rec = internalReq(t, s, "GET", "/api/tasks/"+tid, nil)
		var one map[string]any
		if rec.Code == 200 {
			_ = json.Unmarshal(rec.Body.Bytes(), &one)
		} else {
			continue
		}
		if st, _ := one["status"].(string); st == "done" || st == "failed" {
			final = one
			break
		}
	}
	if final == nil {
		t.Fatal("任务 30s 内未到达终态（done/failed）")
	}
	if final["scan_id"] == nil {
		t.Fatalf("任务应回写 scan_id: %+v", final)
	}
	if final["finished_at"] == nil {
		t.Fatalf("任务应回写 finished_at: %+v", final)
	}
	if st := final["status"].(string); st == "done" {
		if r, _ := final["result"].(string); !strings.Contains(r, "扫描") {
			t.Fatalf("done 任务应含扫描结果摘要: %+v", final)
		}
	} else if final["error"] == nil {
		t.Fatalf("failed 任务应含失败原因: %+v", final)
	}
}

// TestToolsRepairAllNonRoot 非 root 环境修复接口返回手工命令（结构完整，可展示）。
func TestToolsRepairAllNonRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root 环境走真实安装路径，此用例仅覆盖非 root")
	}
	s := newTestServer(t, []string{"echo"})
	rec := internalReq(t, s, "POST", "/api/tools/repair-all", nil)
	if rec.Code != 200 {
		t.Fatalf("POST /api/tools/repair-all: %d %s", rec.Code, rec.Body.String())
	}
	var d struct {
		Repaired []map[string]any `json:"repaired"`
		Failed   []map[string]any `json:"failed"`
		Summary  string           `json:"summary"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(d.Summary, "修复") {
		t.Fatalf("summary 缺失: %+v", d)
	}
	for _, f := range d.Failed {
		if f["reason"] == nil || !strings.Contains(f["reason"].(string), "root") {
			t.Fatalf("非 root 失败项应含手工执行提示: %+v", f)
		}
	}
}

var _ = httptest.NewRecorder
