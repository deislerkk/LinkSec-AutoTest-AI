// Package agentloop Go 侧真实 function-calling 循环（M1-4，ADR-005）。
// 对照基准：Python ai_analyst._real_agent / _mock_agent。
package agentloop

import (
	"context"
	"fmt"
	"regexp"
)

// LLM 供应商接缝（真实适配器在 httpapi，mock 适配器本包提供）。
type LLM interface {
	// ChatTools 一轮带工具对话；返回文本回复与工具调用块。
	ChatTools(ctx context.Context, msgs []Message, tools []map[string]any) (Reply, Usage, error)
}

// Message 循环内消息（system/user/assistant/tool）。
type Message struct {
	Role    string `json:"role"`    // system/user/assistant/tool
	Content string `json:"content"` // assistant 带 tool_calls 时为空
	ToolCalls []ToolCall `json:"tool_calls,omitempty"`
	ToolCallID string    `json:"tool_call_id,omitempty"`
}

// ToolCall 一次工具调用。
type ToolCall struct {
	ID   string
	Name string
	Args []byte // JSON 参数
}

// Reply 一轮 LLM 回复。
type Reply struct {
	Final     string
	ToolCalls []ToolCall
}

// Usage token 用量。
type Usage struct {
	In, Out   int
	Model     string
	Estimated bool
}

// Add 累加用量。
func (u *Usage) Add(o Usage) {
	u.In += o.In
	u.Out += o.Out
	if o.Model != "" {
		u.Model = o.Model
	}
	u.Estimated = u.Estimated || o.Estimated
}

// ToolCaller 工具执行接缝（由 httpapi 用 toolinvoker + MCP 适配满足）。
type ToolCaller interface {
	Call(ctx context.Context, name string, args []byte) (string, error)
}

// Record 单次工具调用的证据记录（对齐 Python _real_agent 的 calls 条目）。
type Record struct {
	Tool   string `json:"tool"`
	Params []byte `json:"params"`
	Result string `json:"result"`
	Error  bool   `json:"is_error,omitempty"`
}

// Result 循环结果。
type Result struct {
	Analysis   string
	ToolCalls  []Record
	Iterations int
}

// Loop 循环主体。
type Loop struct {
	llm   LLM
	tools ToolCaller
}

// New 创建循环。
func New(llm LLM, tools ToolCaller) *Loop { return &Loop{llm: llm, tools: tools} }

// Run 执行循环（对照 _real_agent ai_analyst.py:370-422）：
// for i < maxIters：ChatTools → 无工具调用即返回最终文本；有则逐块执行并回流 tool 消息。
// maxIters 达到上限时优雅收尾（返回提示文本，不 panic）。
func (l *Loop) Run(ctx context.Context, goal string, toolSchemas []map[string]any, maxIters int) (Result, Usage, error) {
	if maxIters <= 0 {
		maxIters = 20
	}
	if maxIters > 40 {
		maxIters = 40 // 对齐 API 层上限（ext_v3.py:435）
	}
	if l.llm == nil {
		return Result{}, Usage{}, fmt.Errorf("agentloop：LLM 未配置")
	}
	messages := []Message{{Role: "user", Content: goal}}
	calls := []Record{}
	var usage Usage

	for i := 0; i < maxIters; i++ {
		reply, u, err := l.llm.ChatTools(ctx, messages, toolSchemas)
		usage.Add(u)
		if err != nil {
			return Result{Analysis: "AI 调用失败：" + err.Error(), ToolCalls: calls, Iterations: i + 1}, usage, nil
		}
		if len(reply.ToolCalls) == 0 {
			return Result{Analysis: reply.Final, ToolCalls: calls, Iterations: i + 1}, usage, nil
		}
		// assistant 消息（含工具调用块）
		messages = append(messages, Message{Role: "assistant", ToolCalls: reply.ToolCalls})
		for _, tc := range reply.ToolCalls {
			rec := Record{Tool: tc.Name, Params: tc.Args}
			if l.tools == nil {
				rec.Result = "工具执行器未配置"
				rec.Error = true
			} else {
				out, cerr := l.tools.Call(ctx, tc.Name, tc.Args)
				if cerr != nil {
					rec.Result = "工具执行异常：" + cerr.Error()
					rec.Error = true
				} else {
					rec.Result = truncate(out, 2000)
				}
			}
			calls = append(calls, rec)
			messages = append(messages, Message{Role: "tool", ToolCallID: tc.ID, Content: rec.Result})
		}
	}
	return Result{
		Analysis:   "达到最大迭代次数，任务未完全收敛。",
		ToolCalls:  calls,
		Iterations: maxIters,
	}, usage, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// ── mock 适配器（对齐 _mock_agent ai_analyst.py:424-454：确定性序列）───

var targetRe = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?|[a-zA-Z0-9.-]+\.(?:com|cn|net|org|local|lan|example))`)

// MockLLM 无 LLM Key 时的确定性序列：list_assets → nmap_scan → 汇总分析。
type MockLLM struct {
	// Sequence 可覆盖默认序列（测试注入）。
	Sequence []Reply
	step     int
}

// NewMockLLM 创建默认序列的 mock 适配器。
func NewMockLLM() *MockLLM {
	return &MockLLM{}
}

// ChatTools 按内置序列返回：第 1 轮 list_assets、第 2 轮 nmap_scan（目标提取）、第 3 轮汇总。
func (m *MockLLM) ChatTools(ctx context.Context, msgs []Message, tools []map[string]any) (Reply, Usage, error) {
	seq := m.Sequence
	step := m.step
	m.step++
	u := Usage{Model: "mock", Estimated: true}
	if seq != nil && step < len(seq) {
		return seq[step], u, nil
	}
	toolResults := []string{}
	for _, msg := range msgs {
		if msg.Role == "tool" {
			toolResults = append(toolResults, msg.Content)
		}
	}
	switch len(toolResults) {
	case 0:
		if hasTool(tools, "list_assets") {
			return Reply{ToolCalls: []ToolCall{{ID: "call_1", Name: "list_assets", Args: []byte(`{}`)}}}, u, nil
		}
		return Reply{Final: "（mock）无可用工具，无法执行资产盘点。"}, u, nil
	case 1:
		if hasTool(tools, "nmap_scan") {
			goal := ""
			for _, msg := range msgs {
				if msg.Role == "user" {
					goal = msg.Content
				}
			}
			target := "127.0.0.1"
			if mm := targetRe.FindString(goal); mm != "" {
				target = mm
			}
			profile := "full_pentest"
			if hasTool(tools, "nmap_scan") {
				_ = profile
			}
			args := fmt.Sprintf(`{"target":%q,"profile":"full_pentest"}`, target)
			return Reply{ToolCalls: []ToolCall{{ID: "call_2", Name: "nmap_scan", Args: []byte(args)}}}, u, nil
		}
		return Reply{Final: "（mock）无扫描工具。"}, u, nil
	default:
		summary := fmt.Sprintf("已完成模拟编排（真实调用工具 %d 次）。分析结论：基于工具实际返回结果，请结合漏洞管理页分级处置。", len(toolResults))
		return Reply{Final: summary}, u, nil
	}
}

func hasTool(tools []map[string]any, name string) bool {
	for _, t := range tools {
		if fmt.Sprint(t["name"]) == name {
			return true
		}
	}
	return false
}
