package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// 测试资源阀门：假适配器的调用与证据记录都有硬上限，
// 任何失控循环都会让断言失败，而不是把测试机拖死。
const (
	testMaxProviderCalls = 64
	testMaxEvidence      = 128
)

type fakeProvider struct {
	mu      sync.Mutex
	tools   []ExternalTool
	servers map[string]bool
	calls   int
	result  ExternalResult
	err     error
}

func (p *fakeProvider) ExternalTools() []ExternalTool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]ExternalTool(nil), p.tools...)
}

func (p *fakeProvider) ServerExists(server string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.servers[server]
}

func (p *fakeProvider) CallExternal(_ context.Context, server, tool string, args json.RawMessage) (ExternalResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	if p.calls > testMaxProviderCalls {
		return ExternalResult{}, fmt.Errorf("fake provider call cap %d exceeded", testMaxProviderCalls)
	}
	if p.result.GateReason == "" && p.err == nil && p.result.Content == "" {
		return ExternalResult{Content: "remote " + server + "/" + tool + " " + string(args)}, nil
	}
	return p.result, p.err
}

func (p *fakeProvider) callCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

type fakeRecorder struct {
	mu    sync.Mutex
	cap   int
	items []Evidence
}

func newFakeRecorder() *fakeRecorder { return &fakeRecorder{cap: testMaxEvidence} }

func (r *fakeRecorder) ToolCalled(ev Evidence) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.items) >= r.cap {
		return
	}
	r.items = append(r.items, ev)
}

func (r *fakeRecorder) list() []Evidence {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Evidence(nil), r.items...)
}

func testCatalog(p Provider) *Catalog {
	c := NewCatalog(p)
	c.Register(Tool{
		Name: "nmap_scan", Description: "扫描", Binaries: []string{"nmap", "nikto"},
		Run: echoRun("scan"),
	})
	c.Register(Tool{
		Name: "get_facts", Description: "读事实", Run: echoRun("facts"),
	})
	c.Register(Tool{
		Name: "hydra_attack", Description: "爆破", Binaries: []string{"hydra"},
		Run: echoRun("hydra"),
	})
	return c
}

func echoRun(prefix string) func(context.Context, map[string]any) (string, error) {
	return func(_ context.Context, args map[string]any) (string, error) {
		blob, _ := json.Marshal(args)
		return prefix + " " + string(blob), nil
	}
}

func TestCatalogResolvesInternalAndExternal(t *testing.T) {
	p := &fakeProvider{
		tools: []ExternalTool{
			{Server: "srv", Tool: "echo", Description: "回显", Parameters: map[string]any{"type": "object"}},
			{Server: "srv", Tool: "big", Description: "大结果"},
		},
		servers: map[string]bool{"srv": true, "off": true},
	}
	c := testCatalog(p)

	got, ok := c.resolve("nmap_scan")
	if !ok || got.schema.Source != SourceInternal || got.tool == nil || got.server != "" {
		t.Fatalf("内部工具解析异常: %+v ok=%v", got, ok)
	}

	got, ok = c.resolve("mcp__srv__echo")
	if !ok || got.schema.Source != SourceMCP || got.server != "srv" || got.remote != "echo" {
		t.Fatalf("外部工具解析异常: %+v ok=%v", got, ok)
	}

	// 注册表未列出但 server 在配置中声明：交给适配器门控，而不是报未知工具。
	got, ok = c.resolve("mcp__off__secret")
	if !ok || got.server != "off" || got.remote != "secret" {
		t.Fatalf("未启用 server 的工具应可解析到门控: %+v ok=%v", got, ok)
	}
	if _, ok := c.resolve("mcp__nope__echo"); ok {
		t.Fatal("未声明 server 不应解析成功")
	}
	if _, ok := c.resolve("unknown"); ok {
		t.Fatal("未知工具不应解析成功")
	}

	internal, external := c.Internal(), c.External()
	if len(internal) != 3 || internal[0].Name != "nmap_scan" || internal[2].Name != "hydra_attack" {
		t.Fatalf("内部目录顺序异常: %+v", internal)
	}
	if len(external) != 2 || external[0].Name != "mcp__srv__big" || external[1].Name != "mcp__srv__echo" {
		t.Fatalf("外部目录排序异常: %+v", external)
	}
	if all := c.Schemas(); len(all) != 5 {
		t.Fatalf("目录总数 = %d, want 5", len(all))
	}
}

func TestCatalogRegisterPanicsOnDuplicatesAndEmpty(t *testing.T) {
	c := NewCatalog(nil)
	c.Register(Tool{Name: "a", Run: echoRun("a")})
	mustPanic(t, func() { c.Register(Tool{Name: "a", Run: echoRun("b")}) })
	mustPanic(t, func() { c.Register(Tool{Name: "", Run: echoRun("b")}) })
	mustPanic(t, func() { c.Register(Tool{Name: "b"}) })
}

func mustPanic(t *testing.T, fn func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic")
		}
	}()
	fn()
}

func TestCatalogAllowedKeepsWhitelistAsBoundary(t *testing.T) {
	p := &fakeProvider{tools: []ExternalTool{{Server: "srv", Tool: "echo"}}, servers: map[string]bool{"srv": true}}
	c := testCatalog(p)

	got := c.Allowed([]string{"nmap"})
	want := []string{"get_facts", "nmap_scan"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("Allowed(nmap) = %v, want %v", got, want)
	}
	if contains(got, "hydra_attack") {
		t.Fatalf("未在白名单的 hydra_attack 不应放行: %v", got)
	}
	got = c.Allowed([]string{"hydra", "mcp__srv__echo"})
	if !contains(got, "hydra_attack") || !contains(got, "mcp__srv__echo") || contains(got, "nmap_scan") {
		t.Fatalf("Allowed(hydra,外部) = %v", got)
	}
	// 空白名单仍然放行不需要外部二进制的通用工具，但绝不放行扫描/爆破。
	got = c.Allowed(nil)
	if contains(got, "nmap_scan") || contains(got, "hydra_attack") || !contains(got, "get_facts") {
		t.Fatalf("空白名单放行范围异常: %v", got)
	}
}

func TestInvokerInternalCallRecordsEvidence(t *testing.T) {
	rec := newFakeRecorder()
	inv := NewInvoker(testCatalog(nil), Policy{}, rec)

	res, err := inv.Call(context.Background(), Request{
		Name: "nmap_scan", Args: json.RawMessage(`{"target":"10.0.0.5"}`),
		Actor: "recon", ConversationID: "conv-1",
	})
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if res.Content != `scan {"target":"10.0.0.5"}` || res.IsError || res.Meta.Gated {
		t.Fatalf("结果异常: %+v", res)
	}
	if res.Meta.Name != "nmap_scan" || res.Meta.Source != SourceInternal || res.Meta.Server != "" {
		t.Fatalf("元数据异常: %+v", res.Meta)
	}
	if res.Meta.ArgsSummary != `{"target":"10.0.0.5"}` || res.Meta.ResultSummary == "" || res.Meta.ElapsedMs < 0 {
		t.Fatalf("摘要/耗时异常: %+v", res.Meta)
	}

	if inv.Policy().Budget != DefaultBudget || inv.Policy().MaxResultBytes != DefaultMaxResultBytes {
		t.Fatalf("默认策略异常: %+v", inv.Policy())
	}

	items := rec.list()
	if len(items) != 1 {
		t.Fatalf("证据条数 = %d, want 1", len(items))
	}
	ev := items[0]
	if ev.ID == "" || ev.Name != "nmap_scan" || ev.Source != SourceInternal ||
		ev.Actor != "recon" || ev.ConversationID != "conv-1" || ev.Gated || ev.CreatedAt == "" {
		t.Fatalf("证据异常: %+v", ev)
	}
}

func TestInvokerRejects(t *testing.T) {
	cases := []struct {
		name      string
		prepare   func(*Invoker)
		req       Request
		policy    Policy
		wantErr   error
		wantGated bool
		wantIn    string
	}{
		{
			name: "未知工具", req: Request{Name: "nope"},
			wantErr: ErrUnknownTool, wantGated: true, wantIn: "未知工具",
		},
		{
			name: "白名单", req: Request{Name: "nmap_scan", Allowed: []string{"get_facts"}},
			wantGated: true, wantIn: "白名单",
		},
		{
			name: "参数非法", req: Request{Name: "nmap_scan", Args: json.RawMessage(`[1,2]`)},
			wantErr: ErrBadArgs, wantGated: true, wantIn: "合法",
		},
		{
			name: "参数超限", req: Request{Name: "nmap_scan", Args: json.RawMessage(`{"x":"` + strings.Repeat("a", 32) + `"}`)},
			policy: Policy{MaxArgsBytes: 16}, wantGated: true, wantIn: "超限",
		},
		{
			name: "预算耗尽",
			prepare: func(i *Invoker) {
				if _, err := i.Call(context.Background(), Request{Name: "nmap_scan", ConversationID: "c"}); err != nil {
					t.Fatalf("预热调用: %v", err)
				}
			},
			req:    Request{Name: "nmap_scan", ConversationID: "c"},
			policy: Policy{Budget: 1}, wantGated: true, wantIn: "上限",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv := NewInvoker(testCatalog(nil), tc.policy, newFakeRecorder())
			if tc.prepare != nil {
				tc.prepare(inv)
			}
			res, err := inv.Call(context.Background(), tc.req)
			if err == nil {
				t.Fatalf("expected error")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
			if res.Meta.Gated != tc.wantGated || !strings.Contains(res.Meta.GateReason, tc.wantIn) {
				t.Fatalf("门控元数据异常: %+v", res.Meta)
			}
			if !strings.Contains(res.Content, "门控拒绝") {
				t.Fatalf("门控结果应带拒绝原因: %q", res.Content)
			}
		})
	}
}

func TestInvokerExternalCallAndAdapterGate(t *testing.T) {
	p := &fakeProvider{
		tools:   []ExternalTool{{Server: "srv", Tool: "echo", Description: "回显"}},
		servers: map[string]bool{"srv": true},
	}
	rec := newFakeRecorder()
	inv := NewInvoker(testCatalog(p), Policy{}, rec)

	res, err := inv.Call(context.Background(), Request{Name: "mcp__srv__echo", Args: json.RawMessage(`{"text":"hi"}`), ConversationID: "c1"})
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if !strings.HasPrefix(res.Content, "remote srv/echo") || res.IsError || res.Meta.Gated {
		t.Fatalf("外部结果异常: %+v", res)
	}
	if res.Meta.Source != SourceMCP || res.Meta.Server != "srv" || res.Meta.Tool != "echo" {
		t.Fatalf("外部元数据异常: %+v", res.Meta)
	}
	if p.callCount() != 1 {
		t.Fatalf("provider calls = %d", p.callCount())
	}

	// 适配器门控：调用不执行、证据标记 gated，且不占会话预算。
	p.mu.Lock()
	p.result = ExternalResult{Content: "[门控拒绝] server 未启用", GateReason: "server 未启用"}
	p.err = errors.New("server 未启用")
	p.mu.Unlock()
	inv.policy.Budget = 1
	res, err = inv.Call(context.Background(), Request{Name: "mcp__srv__echo", ConversationID: "c2"})
	if err == nil || !res.Meta.Gated || !strings.Contains(res.Meta.GateReason, "未启用") {
		t.Fatalf("适配器门控异常: res=%+v err=%v", res, err)
	}
	// 门控被释放后，同一会话仍可执行一次。
	p.mu.Lock()
	p.result, p.err = ExternalResult{Content: "ok"}, nil
	p.mu.Unlock()
	if _, err := inv.Call(context.Background(), Request{Name: "mcp__srv__echo", ConversationID: "c2"}); err != nil {
		t.Fatalf("门控不应消耗预算: %v", err)
	}
	if _, err := inv.Call(context.Background(), Request{Name: "mcp__srv__echo", ConversationID: "c2"}); err == nil {
		t.Fatal("预算耗尽后应拒绝")
	}

	items := rec.list()
	if len(items) != 4 {
		t.Fatalf("证据条数 = %d, want 4", len(items))
	}
	if !items[1].Gated || items[1].GateReason == "" || items[1].Source != SourceMCP {
		t.Fatalf("门控证据异常: %+v", items[1])
	}
}

func TestInvokerExternalFailureIsNotGated(t *testing.T) {
	p := &fakeProvider{
		tools:   []ExternalTool{{Server: "srv", Tool: "echo"}},
		servers: map[string]bool{"srv": true},
		result:  ExternalResult{},
		err:     errors.New("连接失败"),
	}
	inv := NewInvoker(testCatalog(p), Policy{}, newFakeRecorder())
	res, err := inv.Call(context.Background(), Request{Name: "mcp__srv__echo"})
	if err == nil || res.Meta.Gated {
		t.Fatalf("连接失败不是门控: res=%+v err=%v", res, err)
	}
	if !res.IsError || !strings.Contains(res.Content, "连接失败") {
		t.Fatalf("失败结果异常: %+v", res)
	}
}

func TestInvokerTimeoutIsBounded(t *testing.T) {
	c := NewCatalog(nil)
	c.Register(Tool{
		Name: "slow",
		Run: func(ctx context.Context, _ map[string]any) (string, error) {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(2 * time.Second): // 测试自己的上限：超时未生效时 2s 结束
				return "", errors.New("tool ignored timeout")
			}
		},
	})
	inv := NewInvoker(c, Policy{Timeout: 20 * time.Millisecond}, newFakeRecorder())
	start := time.Now()
	res, err := inv.Call(context.Background(), Request{Name: "slow"})
	elapsed := time.Since(start)
	if err == nil || !res.IsError {
		t.Fatalf("超时应失败: res=%+v err=%v", res, err)
	}
	if elapsed > time.Second {
		t.Fatalf("超时未生效，耗时 %s", elapsed)
	}
	if !strings.Contains(res.Content, "工具执行失败") {
		t.Fatalf("超时结果异常: %q", res.Content)
	}
}

func TestInvokerTruncatesAndSpills(t *testing.T) {
	full := strings.Repeat("x", 64)
	c := NewCatalog(nil)
	c.Register(Tool{Name: "big", Run: func(context.Context, map[string]any) (string, error) { return full, nil }})
	dir := t.TempDir()
	inv := NewInvoker(c, Policy{MaxResultBytes: 16, OverflowDir: dir}, newFakeRecorder())

	res, err := inv.Call(context.Background(), Request{Name: "big"})
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if !res.Truncated || res.Content != full[:16] {
		t.Fatalf("截断异常: %+v", res)
	}
	if res.OverflowPath == "" {
		t.Fatal("应落盘")
	}
	blob, err := os.ReadFile(res.OverflowPath)
	if err != nil || string(blob) != full {
		t.Fatalf("落盘文件异常: %v len=%d", err, len(blob))
	}
	if filepath.Dir(res.OverflowPath) != dir {
		t.Fatalf("落盘目录异常: %s", res.OverflowPath)
	}
}

func TestInvokerTruncatesOnRuneBoundary(t *testing.T) {
	full := strings.Repeat("中", 10) // 30 字节，16 字节处可能落在字符中间
	c := NewCatalog(nil)
	c.Register(Tool{Name: "cn", Run: func(context.Context, map[string]any) (string, error) { return full, nil }})
	inv := NewInvoker(c, Policy{MaxResultBytes: 16}, newFakeRecorder())
	res, err := inv.Call(context.Background(), Request{Name: "cn"})
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if !res.Truncated || len(res.Content) > 16 || !utf8.ValidString(res.Content) {
		t.Fatalf("UTF-8 边界截断异常: %q len=%d", res.Content, len(res.Content))
	}
	if !strings.HasPrefix(full, res.Content) {
		t.Fatalf("截断内容不是前缀: %q", res.Content)
	}
}

func TestInvokerBudgetIsConcurrencySafe(t *testing.T) {
	const budget, workers = 5, 20
	c := NewCatalog(nil)
	c.Register(Tool{Name: "fast", Run: func(context.Context, map[string]any) (string, error) { return "ok", nil }})
	rec := newFakeRecorder()
	inv := NewInvoker(c, Policy{Budget: budget}, rec)

	var wg sync.WaitGroup
	var mu sync.Mutex
	allowed := 0
	for n := 0; n < workers; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := inv.Call(context.Background(), Request{Name: "fast", ConversationID: "same"})
			if err == nil && !res.Meta.Gated {
				mu.Lock()
				allowed++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if allowed != budget {
		t.Fatalf("放行 %d 次，want %d", allowed, budget)
	}
	if got := len(rec.list()); got != workers {
		t.Fatalf("证据条数 = %d, want %d（拒绝也要留证据）", got, workers)
	}
}
