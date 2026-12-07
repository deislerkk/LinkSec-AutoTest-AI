package mcpclient

import (
	"context"
	"encoding/json"
	"net"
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
		CallTimeoutSeconds: 5,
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
	res, err := m.Call(context.Background(), "x", "y", []byte(`{}`))
	if err == nil || !res.Gated || !strings.Contains(res.GateReason, "未在 mcp.json") {
		t.Fatalf("无配置时调用应被门控拒绝，got err=%v res=%+v", err, res)
	}
	if len(m.ExternalTools()) != 0 {
		t.Fatal("无配置时不应有外部工具")
	}
	m.Close()
}

// TestStdioE2E stdio 传输端到端：握手 → 工具清单 → 调用 → allowlist 门控。
// 预算、参数上限、结果截断与证据由 tools 包的测试覆盖，这里不再重复。
func TestStdioE2E(t *testing.T) {
	nodePath(t)
	cfg := stdioCfg([]string{"echo", "big"}) // secret 不放行
	m, err := New(writeConfig(t, cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	m.Start(ctx)

	tools := m.Tools()
	if len(tools) != 2 {
		t.Fatalf("期望 2 个工具（echo/big），得到 %d：%+v", len(tools), tools)
	}

	res, err := m.Call(ctx, "fake-stdio", "echo", []byte(`{"text":"hello"}`))
	if err != nil {
		t.Fatalf("Call echo: %v", err)
	}
	if res.Content != "echo: hello" || res.Gated {
		t.Fatalf("echo 结果异常: %+v", res)
	}

	// allowlist 门控：secret 未放行
	res, err = m.Call(ctx, "fake-stdio", "secret", []byte(`{}`))
	if err == nil || !res.Gated || !strings.Contains(res.GateReason, "allowlist") {
		t.Fatalf("secret 应被 allowlist 拒绝: err=%v res=%+v", err, res)
	}

	// 传输层不截断：结果大小策略在 tools.Invoker。
	res, err = m.Call(ctx, "fake-stdio", "big", []byte(`{}`))
	if err != nil {
		t.Fatalf("Call big: %v", err)
	}
	if len(res.Content) < 50*1024 {
		t.Fatalf("big 结果长度 = %d，传输层不应截断", len(res.Content))
	}

	// 未知工具：服务器返回错误，客户端不伪造成功。
	if _, err := m.Call(ctx, "fake-stdio", "nope", []byte(`{}`)); err == nil {
		t.Fatal("未知工具应返回错误")
	}

	// tools.Provider 适配器：目录与调用都走同一份实现。
	ext := m.ExternalTools()
	if len(ext) != 2 || ext[0].Server != "fake-stdio" {
		t.Fatalf("ExternalTools 异常: %+v", ext)
	}
	out, err := m.CallExternal(ctx, "fake-stdio", "echo", []byte(`{"text":"adapter"}`))
	if err != nil || out.Content != "echo: adapter" || out.GateReason != "" {
		t.Fatalf("CallExternal 异常: out=%+v err=%v", out, err)
	}
}

// TestDisabledServer 未启用的 server 拒绝调用。
func TestDisabledServer(t *testing.T) {
	nodePath(t)
	abs, _ := filepath.Abs("testdata/fake_stdio_server.mjs")
	cfg := &Config{MaxCallsPerSession: 50, CallTimeoutSeconds: 5,
		Servers: []ServerConfig{{Name: "off", Transport: "stdio", Command: "node",
			Args: []string{abs}, Enabled: false}}}
	m, err := New(writeConfig(t, cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	m.Start(ctx)
	if got := len(m.Tools()); got != 0 {
		t.Fatalf("禁用 server 不应出现在工具清单，得到 %d", got)
	}
	res, err := m.Call(ctx, "off", "echo", []byte(`{}`))
	if err == nil || !res.Gated || !strings.Contains(res.GateReason, "未启用") {
		t.Fatalf("禁用 server 调用应被拒绝: err=%v res=%+v", err, res)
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
	t.Cleanup(func() {
		if srv.Process != nil {
			_ = srv.Process.Kill()
			_, _ = srv.Process.Wait()
		}
	})
	// 轮询端口就绪（最多 3s），避免固定 sleep 拖慢测试。
	ready := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:9000", 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Skip("假 HTTP 服务器未在 3s 内就绪")
	}

	cfg := &Config{MaxCallsPerSession: 50, CallTimeoutSeconds: 5,
		Servers: []ServerConfig{{Name: "fake-http", Transport: "http",
			URL: "http://127.0.0.1:9000/mcp", Enabled: true}}}
	m, err := New(writeConfig(t, cfg))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	m.Start(ctx)

	if len(m.Tools()) != 3 {
		t.Fatalf("HTTP server 应列出 3 个工具，得到 %d", len(m.Tools()))
	}
	res, err := m.Call(ctx, "fake-http", "echo", []byte(`{"text":"http-hello"}`))
	if err != nil {
		t.Fatalf("HTTP Call: %v", err)
	}
	if res.Content != "echo: http-hello" || res.Gated {
		t.Fatalf("HTTP echo 异常: %+v", res)
	}
}
