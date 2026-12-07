package ai

// Mock 适配器：没有 LLM Key 时的显式降级模式。它从不声称自己是真实模型，
// 用量按字符数估算并标记 Estimated=true（台账与响应都带这个标记），
// 因此演示数据不会被误读成供应商计量。

import (
	"context"
	"strings"
)

// Mock 是显式 mock 供应商。输出是确定性的关键词分析，便于测试断言。
type Mock struct{}

// Model 返回 "mock"：前端据此显示「模拟模式」，不显示成真实模型名。
func (Mock) Model() string { return "mock" }

// Chat 返回关键词分析。没有网络、没有等待，用量是从文本长度估算的。
func (Mock) Chat(_ context.Context, req Request) (Response, error) {
	if strings.TrimSpace(req.Prompt) == "" {
		return Response{}, &Error{Kind: ErrEmptyPrompt}
	}
	text := MockAnalysis(req.Prompt)
	usage := Usage{
		PromptTokens:     estimateTokens(req.System + "\n" + req.Prompt),
		CompletionTokens: estimateTokens(text),
		Estimated:        true,
		Calls:            1,
	}
	return Response{Text: text, Usage: usage.normalized()}, nil
}

// MockAnalysis 是确定性的关键词分析（对齐 Python _mock_analyze 风格）。
func MockAnalysis(prompt string) string {
	var b strings.Builder
	low := strings.ToLower(prompt)
	b.WriteString("**AI 分析结论（模拟模式）**\n\n")
	if strings.Contains(low, "注入") || strings.Contains(low, "sql") {
		b.WriteString("- 检测到注入类风险特征：建议对全部外部输入做参数化与白名单校验。\n")
	}
	if strings.Contains(low, "越权") || strings.Contains(low, "idor") {
		b.WriteString("- 检测到越权访问风险：建议在服务端校验资源属主并引入授权中间件。\n")
	}
	if strings.Contains(low, "xss") || strings.Contains(low, "跨站") {
		b.WriteString("- 检测到 XSS 风险：统一转义输出并使用安全的渲染方式。\n")
	}
	if strings.Contains(low, "密钥") || strings.Contains(low, "secret") {
		b.WriteString("- 检测到硬编码凭据风险：迁移至密钥托管并轮换历史提交。\n")
	}
	b.WriteString("\n建议按 CVSS 与业务影响排序修复：P0 立即处置，P1 一周内，P2 纳入维护窗口。")
	return b.String()
}

// estimateTokens 按「约 4 个字符 = 1 token」估算。它只是数量级估计，
// 所以调用方必须保留 Estimated=true；不要用它冒充供应商计量。
func estimateTokens(s string) int {
	if s == "" {
		return 0
	}
	return len([]rune(s))/4 + 1
}
