package agentloop

// M1-4 agentloop 测试：fake LLM 注入（工具调用→结果回流→下一轮）、max_iters 优雅收尾、工具失败路径。
import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// fakeLLM 脚本化 LLM：按轮次返回工具调用/最终文本。
type fakeLLM struct {
	replies []Reply
	gotMsgs [][]Message
}

func (f *fakeLLM) ChatTools(ctx context.Context, msgs []Message, tools []map[string]any) (Reply, Usage, error) {
	f.gotMsgs = append(f.gotMsgs, msgs)
	i := len(f.gotMsgs) - 1
	if i < len(f.replies) {
		return f.replies[i], Usage{Model: "fake", In: 10, Out: 5}, nil
	}
	return Reply{Final: "stop"}, Usage{Model: "fake", In: 10, Out: 5}, nil
}

type fakeTools struct{ calls []string }

func (f *fakeTools) Call(ctx context.Context, name string, args []byte) (string, error) {
	f.calls = append(f.calls, name+":"+string(args))
	return name + "-result", nil
}

// TestLoopToolRoundTrip 工具调用 → 结果回流 → 下一轮（核心循环语义）。
func TestLoopToolRoundTrip(t *testing.T) {
	llm := &fakeLLM{replies: []Reply{
		{ToolCalls: []ToolCall{{ID: "c1", Name: "list_assets", Args: []byte(`{}`)}}},
		{ToolCalls: []ToolCall{{ID: "c2", Name: "nmap_scan", Args: []byte(`{"target":"10.0.0.1"}`)}}},
		{Final: "分析完成"},
	}}
	tools := &fakeTools{}
	l := New(llm, tools)
	res, usage, err := l.Run(context.Background(), "对 10.0.0.1 做扫描", nil, 20)
	if err != nil {
		t.Fatal(err)
	}
	if res.Analysis != "分析完成" || res.Iterations != 3 {
		t.Fatalf("循环结果异常：%+v", res)
	}
	if len(tools.calls) != 2 || tools.calls[0] != "list_assets:{}" {
		t.Fatalf("工具调用异常：%v", tools.calls)
	}
	if usage.In != 30 || usage.Out != 15 || usage.Model != "fake" {
		t.Fatalf("用量累加异常：%+v", usage)
	}
	// 结果必须回流给 LLM（第 2 轮消息包含 tool 角色 + 上一轮结果）
	round2 := llm.gotMsgs[1]
	found := false
	for _, m := range round2 {
		if m.Role == "tool" && m.Content == "list_assets-result" {
			found = true
		}
	}
	if !found {
		t.Fatalf("工具结果未回流：%+v", round2)
	}
}

// TestLoopMaxItersGraceful max_iters 达到上限优雅收尾（不 panic）。
func TestLoopMaxItersGraceful(t *testing.T) {
	llm := &fakeLLM{}
	for i := 0; i < 40; i++ {
		llm.replies = append(llm.replies, Reply{ToolCalls: []ToolCall{{ID: fmt.Sprintf("c%d", i), Name: "loop_tool", Args: []byte(`{}`)}}})
	}
	tools := &fakeTools{}
	l := New(llm, tools)
	res, _, err := l.Run(context.Background(), "goal", nil, 3)
	if err != nil {
		t.Fatal(err)
	}
	if res.Iterations != 3 || !strings.Contains(res.Analysis, "最大迭代次数") {
		t.Fatalf("应优雅收尾：%+v", res)
	}
	if len(res.ToolCalls) != 3 {
		t.Fatalf("应恰好执行 3 次工具：%d", len(res.ToolCalls))
	}
}

// TestLoopToolErrorPath 工具失败 → 错误结果回流，循环继续。
func TestLoopToolErrorPath(t *testing.T) {
	llm := &fakeLLM{replies: []Reply{
		{ToolCalls: []ToolCall{{ID: "c1", Name: "boom", Args: []byte(`{}`)}}},
		{Final: "失败后仍收尾"},
	}}
	tools := &fakeTools{}
	_ = tools
	boom := &fakeBoomTools{}
	l := New(llm, boom)
	res, _, err := l.Run(context.Background(), "goal", nil, 20)
	if err != nil {
		t.Fatal(err)
	}
	if res.Analysis != "失败后仍收尾" || len(res.ToolCalls) != 1 || !res.ToolCalls[0].Error {
		t.Fatalf("工具失败路径异常：%+v", res)
	}
}

type fakeBoomTools struct{}

func (f *fakeBoomTools) Call(ctx context.Context, name string, args []byte) (string, error) {
	return "", fmt.Errorf("工具崩溃")
}

// TestMockLLMDeterministic mock 适配器确定性序列（list_assets → nmap_scan → 汇总）。
func TestMockLLMDeterministic(t *testing.T) {
	m := NewMockLLM()
	ctx := context.Background()
	tools := []map[string]any{{"name": "list_assets"}, {"name": "nmap_scan"}}
	r1, _, _ := m.ChatTools(ctx, nil, tools)
	if len(r1.ToolCalls) != 1 || r1.ToolCalls[0].Name != "list_assets" {
		t.Fatalf("第 1 轮应为 list_assets：%+v", r1)
	}
	msgs := []Message{{Role: "user", Content: "对 192.168.1.0/24 执行渗透测试"},
		{Role: "assistant", ToolCalls: r1.ToolCalls},
		{Role: "tool", Content: "list_assets-result"}}
	r2, _, _ := m.ChatTools(ctx, msgs, tools)
	if len(r2.ToolCalls) != 1 || r2.ToolCalls[0].Name != "nmap_scan" {
		t.Fatalf("第 2 轮应为 nmap_scan：%+v", r2)
	}
	if !strings.Contains(string(r2.ToolCalls[0].Args), "192.168.1.0/24") {
		t.Fatalf("目标提取失败：%s", r2.ToolCalls[0].Args)
	}
	r3, _, _ := m.ChatTools(ctx, append(msgs, Message{Role: "tool", Content: "scan-result"}), tools)
	if r3.Final == "" || len(r3.ToolCalls) != 0 {
		t.Fatalf("第 3 轮应最终文本：%+v", r3)
	}
}

// TestLoopWithMock 完整 mock 循环端到端（确定性执行路径）。
func TestLoopWithMock(t *testing.T) {
	tools := &fakeTools{}
	l := New(NewMockLLM(), tools)
	schemas := []map[string]any{{"name": "list_assets"}, {"name": "nmap_scan"}}
	res, usage, err := l.Run(context.Background(), "对 10.0.0.99 做资产盘点与扫描", schemas, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.ToolCalls) != 2 {
		t.Fatalf("mock 序列应 2 次工具调用：%+v", res.ToolCalls)
	}
	if !usage.Estimated || usage.Model != "mock" {
		t.Fatalf("mock 用量应 estimated + model=mock：%+v", usage)
	}
	if !strings.Contains(res.Analysis, "模拟编排") {
		t.Fatalf("汇总文本异常：%s", res.Analysis)
	}
}
