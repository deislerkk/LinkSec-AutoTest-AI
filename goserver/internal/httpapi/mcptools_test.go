package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"linksec/goserver/internal/config"
	"linksec/goserver/internal/mcpclient"
)

// newTestServer 构造带假 stdio MCP 服务器的 Server（内部令牌 test-internal-token）。
func newTestServer(t *testing.T, allowlist []string) *Server {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node 不可用，跳过")
	}
	dir := t.TempDir()
	abs, _ := filepath.Abs("../mcpclient/testdata/fake_stdio_server.mjs")
	mcpCfg := map[string]any{
		"max_calls_per_session": 50,
		"call_timeout_seconds":  30,
		"result_dir":            filepath.Join(dir, "tool_results"),
		"servers": []map[string]any{
			{
				"name": "fake-stdio", "transport": "stdio",
				"command": "node", "args": []string{abs},
				"enabled": true, "tools_allowlist": allowlist,
			},
			{
				"name": "locked-stdio", "transport": "stdio",
				"command": "node", "args": []string{abs},
				"enabled": false, "tools_allowlist": []string{"echo"},
			},
		},
	}
	cfgPath := filepath.Join(dir, "mcp.json")
	data, _ := json.Marshal(mcpCfg)
	if err := os.WriteFile(cfgPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LINKSEC_MCP_CONFIG", cfgPath)
	t.Setenv("LINKSEC_DB", filepath.Join(dir, "test.db"))
	t.Setenv("LINKSEC_SECRET", "test-secret")
	t.Setenv("LINKSEC_INTERNAL_TOKEN", "test-internal-token")
	t.Setenv("LINKSEC_FLUSH_MS", "0")

	s, err := New(config.FromEnv())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	// 等待 MCP 启动（异步）
	for i := 0; i < 50; i++ {
		if len(s.mcp.Tools()) > 0 {
			return s
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("MCP 工具未在 5s 内就绪")
	return nil
}

func internalReq(t *testing.T, s *Server, method, path string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-LinkSec-Internal", "test-internal-token")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

// TestListAgentTools GET /api/tools：内部 7 项 + 外部 allowlist 过滤后的工具。
func TestListAgentTools(t *testing.T) {
	s := newTestServer(t, []string{"echo", "big"})
	rec := internalReq(t, s, "GET", "/api/tools", nil)
	if rec.Code != 200 {
		t.Fatalf("GET /api/tools: %d %s", rec.Code, rec.Body.String())
	}
	var d struct {
		Internal []map[string]any `json:"internal"`
		External []map[string]any `json:"external"`
		Total    int              `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Internal) != 7 {
		t.Fatalf("内部工具应为 7 项，得到 %d", len(d.Internal))
	}
	if len(d.External) != 2 || d.External[0]["name"] != "mcp__fake-stdio__echo" {
		t.Fatalf("外部工具异常: %+v", d.External)
	}
	if d.Total != 9 {
		t.Fatalf("Total 应为 9，得到 %d", d.Total)
	}
}

// TestToolsCallE2E POST /api/tools/call：外部工具执行 + 证据元数据 + 证据链节点。
func TestToolsCallE2E(t *testing.T) {
	s := newTestServer(t, []string{"echo", "big", "secret"})

	rec := internalReq(t, s, "POST", "/api/tools/call",
		[]byte(`{"name":"mcp__fake-stdio__echo","args":{"text":"hi"},"conversation_id":"conv-t1"}`))
	if rec.Code != 200 {
		t.Fatalf("POST /api/tools/call: %d %s", rec.Code, rec.Body.String())
	}
	var d struct {
		Content string         `json:"content"`
		Meta    mcpclient.Meta `json:"meta"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.Content != "echo: hi" || d.Meta.Gated || d.Meta.Server != "fake-stdio" || d.Meta.Tool != "echo" {
		t.Fatalf("调用结果异常: %+v", d)
	}
	if d.Meta.ArgsSummary != `{"text":"hi"}` || d.Meta.ResultSummary == "" || d.Meta.ElapsedMs < 0 {
		t.Fatalf("证据元数据缺失: %+v", d.Meta)
	}

	// 会话预算耗尽 → 门控拒绝且原因入证据
	s.mcp.SetSessionUsage("conv-t2", 50)
	rec = internalReq(t, s, "POST", "/api/tools/call",
		[]byte(`{"name":"mcp__fake-stdio__echo","args":{"text":"x"},"conversation_id":"conv-t2"}`))
	if rec.Code != 200 {
		t.Fatalf("门控调用应 200（带 meta.gated）: %d", rec.Code)
	}
	var d2 struct {
		Meta mcpclient.Meta `json:"meta"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &d2)
	if !d2.Meta.Gated || d2.Meta.GateReason == "" {
		t.Fatalf("预算耗尽应门控: %+v", d2.Meta)
	}

	// 攻击链证据节点
	var chain map[string]any
	if !s.chains.Get("agent-tools-evidence", &chain) {
		t.Fatal("证据链 agent-tools-evidence 不存在")
	}
	g, _ := chain["graph"].(map[string]any)
	nodes := anySlice(g["nodes"])
	if len(nodes) != 2 {
		t.Fatalf("证据链应有 2 个节点，得到 %d", len(nodes))
	}
	last := nodes[len(nodes)-1].(map[string]any)
	if last["gated"] != true || last["gate_reason"] == "" {
		t.Fatalf("门控证据节点异常: %+v", last)
	}
}

// TestToolsCallAuth 无内部令牌时 401。
func TestToolsCallAuth(t *testing.T) {
	s := newTestServer(t, []string{"echo"})
	req := httptest.NewRequest("GET", "/api/tools", nil)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("无令牌应 401，得到 %d", rec.Code)
	}
}

// TestListAgentToolsNoMcp 无 MCP 配置时 external 必须为 []（而非 JSON null）。
func TestListAgentToolsNoMcp(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LINKSEC_MCP_CONFIG", filepath.Join(dir, "no-such-mcp.json"))
	t.Setenv("LINKSEC_DB", filepath.Join(dir, "test.db"))
	t.Setenv("LINKSEC_SECRET", "test-secret")
	t.Setenv("LINKSEC_INTERNAL_TOKEN", "test-internal-token")
	t.Setenv("LINKSEC_FLUSH_MS", "0")
	s, err := New(config.FromEnv())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	rec := internalReq(t, s, "GET", "/api/tools", nil)
	if rec.Code != 200 {
		t.Fatalf("GET /api/tools: %d %s", rec.Code, rec.Body.String())
	}
	raw := rec.Body.String()
	var d struct {
		Internal []map[string]any `json:"internal"`
		External []map[string]any `json:"external"`
		Total    int              `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Internal) != 7 || d.External == nil || len(d.External) != 0 || d.Total != 7 {
		t.Fatalf("无配置清单异常: internal=%d external=%v total=%d", len(d.Internal), d.External, d.Total)
	}
	if strings.Contains(raw, `"external":null`) {
		t.Fatalf("external 不得序列化为 null: %s", raw)
	}
}

// TestToolsCallDisabledServer v4.3.0（M3）：未启用 server 的工具经名称解析回退到
// Manager.Call 的确定性门控（enabled=false → gated + 原因入证据），工具名无偏移。
func TestToolsCallDisabledServer(t *testing.T) {
	s := newTestServer(t, []string{"echo"})
	rec := internalReq(t, s, "POST", "/api/tools/call",
		[]byte(`{"name":"mcp__locked-stdio__echo","args":{"text":"x"},"conversation_id":"conv-g"}`))
	if rec.Code != 200 {
		t.Fatalf("门控调用应 200（带 meta.gated）: %d %s", rec.Code, rec.Body.String())
	}
	var d struct {
		Content string         `json:"content"`
		Meta    mcpclient.Meta `json:"meta"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if !d.Meta.Gated || d.Meta.Server != "locked-stdio" || d.Meta.Tool != "echo" {
		t.Fatalf("门控元数据异常: %+v", d.Meta)
	}
	if d.Meta.Tool == "_echo" || !strings.Contains(d.Meta.GateReason, "未启用") {
		t.Fatalf("工具名解析或门控原因异常: %+v", d.Meta)
	}
	if !strings.Contains(d.Content, "门控拒绝") {
		t.Fatalf("门控 content 应含拒绝原因: %s", d.Content)
	}
}

var _ = fmt.Sprintf
