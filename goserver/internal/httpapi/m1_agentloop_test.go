package httpapi

// M1-4/M1-2 验收：内部工具可调用（F-TOOL-1 修复）、agent mock 真循环、MaxIters 生效、目标校验拒绝路径。
import (
	"encoding/json"
	"strings"
	"testing"
)

// TestAgentToolsCallInternal 内部工具经统一入口执行（此前一律 400）。
func TestAgentToolsCallInternal(t *testing.T) {
	s := newTestServer(t, []string{"echo"})

	// nmap_scan：真实调用扫描引擎（沙箱无工具 → 失败语义，但接口返回 200 与内容）
	rec := internalReq(t, s, "POST", "/api/tools/call",
		[]byte(`{"name":"nmap_scan","args":{"target":"127.0.0.1","profile":"quick_recon"},"conversation_id":"conv-t"}`))
	if rec.Code != 200 {
		t.Fatalf("内部工具应 200：%d %s", rec.Code, rec.Body.String())
	}
	var d struct {
		Content string         `json:"content"`
		Meta    map[string]any `json:"meta"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &d)
	if d.Meta["server"] != "internal" || !strings.Contains(d.Content, "扫描") {
		t.Fatalf("内部工具元数据异常：%+v %s", d.Meta, d.Content)
	}

	// 先建项目（事实黑板依赖项目）
	rec = internalReq(t, s, "POST", "/api/projects",
		[]byte(`{"name":"M1 验收项目"}`))
	if rec.Code < 200 || rec.Code >= 300 {
		t.Fatalf("创建项目失败：%d %s", rec.Code, rec.Body.String())
	}

	// upsert_project_fact：写入后 get_facts 可查
	internalReq(t, s, "POST", "/api/tools/call",
		[]byte(`{"name":"upsert_project_fact","args":{"fact_key":"probe-1","category":"target","summary":"测试事实","body":"M1 验收写入"},"conversation_id":"conv-t"}`))
	rec = internalReq(t, s, "POST", "/api/tools/call",
		[]byte(`{"name":"get_facts","args":{},"conversation_id":"conv-t"}`))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "probe-1") {
		t.Fatalf("事实写入/读取失败：%d %s", rec.Code, rec.Body.String())
	}

	// 未知工具拒绝
	rec = internalReq(t, s, "POST", "/api/tools/call",
		[]byte(`{"name":"not_exist_tool","args":{},"conversation_id":"conv-t"}`))
	if rec.Code != 400 {
		t.Fatalf("未知工具应 400：%d", rec.Code)
	}
}

// TestAIAgentMockLoop mock 模式真循环：确定性序列 + 真实工具执行 + 诚实计量。
func TestAIAgentMockLoop(t *testing.T) {
	s := newTestServer(t, []string{"echo"})
	rec := internalReq(t, s, "POST", "/api/ai/agent",
		[]byte(`{"goal":"对 10.0.0.99 进行资产盘点与扫描","max_iters":20}`))
	if rec.Code != 200 {
		t.Fatalf("agent 应 200：%d %s", rec.Code, rec.Body.String())
	}
	var d struct {
		Success    bool   `json:"success"`
		Iterations int    `json:"iterations"`
		Model      string `json:"model"`
		Usage      struct {
			Estimated bool `json:"estimated"`
			Prompt    int  `json:"prompt_tokens"`
		} `json:"usage"`
		ToolCalls []map[string]any `json:"tool_calls"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &d)
	if !d.Success || d.Iterations < 2 {
		t.Fatalf("mock 循环应 ≥2 轮：%+v", d)
	}
	if len(d.ToolCalls) < 2 {
		t.Fatalf("应含 list_assets + nmap_scan 调用：%+v", d.ToolCalls)
	}
	names := []string{}
	for _, c := range d.ToolCalls {
		names = append(names, c["tool"].(string))
	}
	if !strings.Contains(strings.Join(names, ","), "list_assets") ||
		!strings.Contains(strings.Join(names, ","), "nmap_scan") {
		t.Fatalf("确定性序列缺失：%v", names)
	}
	if !d.Usage.Estimated || d.Model != "mock" {
		t.Fatalf("mock 计量应 estimated=true 且 model=mock：%+v", d)
	}
}

// TestAIAgentMaxIters max_iters 真正生效（=1 时恰好一轮收尾）。
func TestAIAgentMaxIters(t *testing.T) {
	s := newTestServer(t, []string{"echo"})
	rec := internalReq(t, s, "POST", "/api/ai/agent",
		[]byte(`{"goal":"对 10.0.0.99 扫描","max_iters":1}`))
	if rec.Code != 200 {
		t.Fatalf("应 200：%d %s", rec.Code, rec.Body.String())
	}
	var d struct {
		Iterations int    `json:"iterations"`
		Analysis   string `json:"analysis"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &d)
	if d.Iterations != 1 {
		t.Fatalf("max_iters=1 应恰好 1 轮：%+v", d)
	}
	if !strings.Contains(d.Analysis, "最大迭代次数") {
		t.Fatalf("应优雅收尾提示：%+v", d)
	}
}

// TestAIAgentTargetValidation 拒绝路径：任务书缺目标 → 400。
func TestAIAgentTargetValidation(t *testing.T) {
	s := newTestServer(t, []string{"echo"})
	rec := internalReq(t, s, "POST", "/api/ai/agent",
		[]byte(`{"goal":"帮我看看资产情况","max_iters":20}`))
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "目标完整性") {
		t.Fatalf("缺目标应 400：%d %s", rec.Code, rec.Body.String())
	}
}
