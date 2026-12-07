package mcpclient

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func nodePath(t *testing.T) string {
	p, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node 不可用，跳过 MCP 客户端集成测试")
	}
	return p
}

func writeConfig(t *testing.T, cfg *Config) string {
	dir := t.TempDir()
	data, _ := json.MarshalIndent(cfg, "", "  ")
	path := filepath.Join(dir, "mcp.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func stdioCfg(allowlist []string) *Config {
	abs, _ := filepath.Abs("testdata/fake_stdio_server.mjs")
	return &Config{
		MaxCallsPerSession: 50,
		CallTimeoutSeconds: 30,
		ResultDir:          filepath.Join(os.TempDir(), "mcp_test_results"),
		Servers: []ServerConfig{{
			Name: "fake-stdio", Transport: "stdio",
			Command: "node", Args: []string{abs},
			Enabled: true, ToolsAllowlist: allowlist,
		}},
	}
}

// TestNoConfig 无配置文件时退化为空实现（行为与 v4.2.0 一致）。
func TestNoConfig(t *testing.T) {
	m, err := New(filepath.Join(t.TempDir(), "mcp.json"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := len(m.Tools()); got != 0 {
		t.Fatalf("无配置时 Tools() 应为空，得到 %d", got)
	}
	_, meta, err := m.Call(context.Background(), "x", "y", []byte(`{}`), "c1")
	if err == nil || !meta.Gated {
		t.Fatalf("无配置时调用应被门控拒绝，got err=%v meta=%+v", err, meta)
	}
	m.Close()
}

// TestStdioE2E stdio 传输端到端：握手 → 工具清单 → 调用 → allowlist 门控 → 截断落盘。
func TestStdioE2E(t *testing.T) {
	nodePath(t)
	cfg := stdioCfg([]string{"echo", "big"}) // secret 不放行
	m, err := New(writeConfig(t, cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	m.Start(ctx)

	tools := m.Tools()
	if len(tools) != 2 {
		t.Fatalf("期望 2 个工具（echo/big），得到 %d：%+v", len(tools), tools)
	}

	// 正常调用
	res, meta, err := m.Call(ctx, "fake-stdio", "echo", []byte(`{"text":"hello"}`), "conv1")
	if err != nil {
		t.Fatalf("Call echo: %v", err)
	}
	if res.Content != "echo: hello" || meta.Gated || meta.ElapsedMs < 0 {
		t.Fatalf("echo 结果异常: res=%+v meta=%+v", res, meta)
	}
	if meta.ArgsSummary != `{"text":"hello"}` {
		t.Fatalf("ArgsSummary 异常: %q", meta.ArgsSummary)
	}

	// allowlist 门控：secret 未放行
	_, meta2, err := m.Call(ctx, "fake-stdio", "secret", []byte(`{}`), "conv1")
	if err == nil || !meta2.Gated || !strings.Contains(meta2.GateReason, "allowlist") {
		t.Fatalf("secret 应被 allowlist 拒绝: err=%v meta=%+v", err, meta2)
	}

	// 超限结果：截断 + 落盘
	res3, meta3, err := m.Call(ctx, "fake-stdio", "big", []byte(`{}`), "conv1")
	if err != nil {
		t.Fatalf("Call big: %v", err)
	}
	if !res3.Truncated || len(res3.Content) != MaxResultBytes || res3.OverflowPath == "" {
		t.Fatalf("big 应截断并落盘: res=%+v", res3)
	}
	if _, err := os.Stat(res3.OverflowPath); err != nil {
		t.Fatalf("落盘文件不可读: %v", err)
	}
	if meta3.Gated {
		t.Fatalf("big 调用不应被门控: %+v", meta3)
	}

	// 会话预算：预置已用次数后耗尽
	m.mu.Lock()
	m.sessions["conv2"] = m.cfg.MaxCallsPerSession
	m.mu.Unlock()
	_, meta4, err := m.Call(ctx, "fake-stdio", "echo", []byte(`{"text":"x"}`), "conv2")
	if err == nil || !meta4.Gated || !strings.Contains(meta4.GateReason, "上限") {
		t.Fatalf("预算耗尽应被门控: err=%v meta=%+v", err, meta4)
	}

	// 参数超限
	bigArgs := []byte(`{"text":"` + strings.Repeat("a", MaxArgsBytes) + `"}`)
	_, meta5, err := m.Call(ctx, "fake-stdio", "echo", bigArgs, "conv1")
	if err == nil || !meta5.Gated || !strings.Contains(meta5.GateReason, "参数") {
		t.Fatalf("参数超限应被门控: err=%v meta=%+v", err, meta5)
	}
}

// TestDisabledServer 未启用的 server 拒绝调用。
func TestDisabledServer(t *testing.T) {
	nodePath(t)
	abs, _ := filepath.Abs("testdata/fake_stdio_server.mjs")
	cfg := &Config{MaxCallsPerSession: 50, CallTimeoutSeconds: 30,
		Servers: []ServerConfig{{Name: "off", Transport: "stdio", Command: "node",
			Args: []string{abs}, Enabled: false}}}
	m, err := New(writeConfig(t, cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	m.Start(context.Background())
	if got := len(m.Tools()); got != 0 {
		t.Fatalf("禁用 server 不应出现在工具清单，得到 %d", got)
	}
	_, meta, err := m.Call(context.Background(), "off", "echo", []byte(`{}`), "c")
	if err == nil || !meta.Gated || !strings.Contains(meta.GateReason, "未启用") {
		t.Fatalf("禁用 server 调用应被拒绝: err=%v meta=%+v", err, meta)
	}
}

// TestHTTPE2E streamable HTTP 传输端到端。
func TestHTTPE2E(t *testing.T) {
	nodePath(t)
	abs, _ := filepath.Abs("testdata/fake_http_server.mjs")
	srv := exec.Command("node", abs)
	if err := srv.Start(); err != nil {
		t.Skip("无法启动假 HTTP 服务器:", err)
	}
	defer srv.Process.Kill()
	time.Sleep(800 * time.Millisecond)

	cfg := &Config{MaxCallsPerSession: 50, CallTimeoutSeconds: 30,
		Servers: []ServerConfig{{Name: "fake-http", Transport: "http",
			URL: "http://127.0.0.1:9000/mcp", Enabled: true}}}
	m, err := New(writeConfig(t, cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	m.Start(ctx)

	if len(m.Tools()) != 3 {
		t.Fatalf("HTTP server 应列出 3 个工具，得到 %d", len(m.Tools()))
	}
	res, meta, err := m.Call(ctx, "fake-http", "echo", []byte(`{"text":"http-hello"}`), "c1")
	if err != nil {
		t.Fatalf("HTTP Call: %v", err)
	}
	if res.Content != "echo: http-hello" || meta.Gated {
		t.Fatalf("HTTP echo 异常: res=%+v meta=%+v", res, meta)
	}
}
