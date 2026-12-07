package ai

// OpenAI 兼容适配器：一个请求、一个响应、一条用量。协议细节只在这里，
// 分析模块与 handler 都不解析供应商 JSON。

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// maxResponseBytes 是响应体上限：供应商返回异常大包时只读到边界，
// 不让一次分析占满内存。
const maxResponseBytes = 4 << 20

// openAI 是 OpenAI 兼容 Chat Completions 适配器（GLM / DeepSeek / Kimi /
// 通义千问 / OpenAI / 自建兼容网关）。
type openAI struct {
	cfg  Config
	doer Doer
}

func (p *openAI) Model() string { return p.cfg.Model }

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResponse struct {
	Choices []struct {
		Message struct {
			Content   string `json:"content"`
			Reasoning string `json:"reasoning_content"`
		} `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
		TotalTokens      int `json:"total_tokens"`
	} `json:"usage"`
}

// Chat 调用一次 /chat/completions。所有失败都返回带类别的 error：
// 未配置、超时、HTTP 状态、解析失败、空正文互不混淆。
func (p *openAI) Chat(ctx context.Context, req Request) (Response, error) {
	if strings.TrimSpace(p.cfg.APIKey) == "" || strings.TrimSpace(p.cfg.BaseURL) == "" {
		return Response{}, &Error{Kind: ErrNotConfigured, Detail: "缺少 LLM_API_KEY 或 LLM_BASE_URL"}
	}
	if strings.TrimSpace(req.Prompt) == "" {
		return Response{}, &Error{Kind: ErrEmptyPrompt}
	}

	maxTokens := req.MaxTokens
	if maxTokens <= 0 {
		maxTokens = 1024
	}
	// 思考模式与正文共享输出预算：预算太小时正文会被思考过程挤空。
	if p.cfg.Thinking == "enabled" && maxTokens < 4096 {
		maxTokens = 4096
	}
	payload := map[string]any{
		"model": p.cfg.Model, "max_tokens": maxTokens, "stream": false,
		"messages": []chatMessage{
			{Role: "system", Content: req.System},
			{Role: "user", Content: req.Prompt},
		},
	}
	if p.cfg.Thinking == "disabled" {
		payload["thinking"] = map[string]any{"type": "disabled"}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return Response{}, &Error{Kind: ErrBadResponse, Detail: err.Error()}
	}

	u := strings.TrimRight(p.cfg.BaseURL, "/") + "/chat/completions"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return Response{}, &Error{Kind: ErrNotConfigured, Detail: err.Error()}
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+p.cfg.APIKey)

	resp, err := p.doer.Do(httpReq)
	if err != nil {
		return Response{}, transportError(err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return Response{}, &Error{Kind: ErrTransport, Detail: "读取响应失败：" + err.Error()}
	}
	if resp.StatusCode >= 400 {
		return Response{}, &Error{Kind: ErrHTTPStatus,
			Detail: fmt.Sprintf("HTTP %d：%s", resp.StatusCode, clip(string(data), 200))}
	}
	var out chatResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return Response{}, &Error{Kind: ErrBadResponse, Detail: err.Error()}
	}
	if len(out.Choices) == 0 {
		return Response{}, &Error{Kind: ErrEmptyReply, Detail: "供应商未返回 choices"}
	}
	text := strings.TrimSpace(out.Choices[0].Message.Content)
	if text == "" {
		detail := "供应商返回空正文"
		if out.Choices[0].Message.Reasoning != "" {
			detail = "正文为空：思考过程耗尽输出预算，请设置 LLM_THINKING=disabled"
		}
		return Response{}, &Error{Kind: ErrEmptyReply, Detail: detail}
	}
	usage := Usage{
		PromptTokens:     out.Usage.PromptTokens,
		CompletionTokens: out.Usage.CompletionTokens,
		TotalTokens:      out.Usage.TotalTokens,
		Calls:            1,
	}
	if usage.PromptTokens == 0 && usage.CompletionTokens == 0 && usage.TotalTokens == 0 {
		// 部分兼容网关不返回 usage。不能把「没报」当成「实测为 0」：
		// 按同一套字符估算给出数量级，并明确标记为估算。
		usage.PromptTokens = estimateTokens(req.System + "\n" + req.Prompt)
		usage.CompletionTokens = estimateTokens(text)
		usage.Estimated = true
	}
	return Response{Text: text, Usage: usage.normalized()}, nil
}
