// Package ai 是模型分析与智能体循环的深模块。
//
// 它拥有三件事：
//
//   - 供应商接缝（Provider）：OpenAI 兼容适配器与显式 Mock 适配器。
//     两个适配器让接缝真实存在；测试注入假 Provider / 假 Doer，不联网。
//   - 分析政策（Analyzer）：提示词边界、错误分类、用量记账。失败是 error，
//     不是空字符串；调用方无法自己编 token 数。
//   - 智能体循环（Agent）：有界轮数、工具经 Tools 接缝、失败即停。
//
// 用量只有一条来源：适配器返回的 Usage。估算值必须带 Estimated=true，
// 台账与 API 响应都原样保留这个标记。
package ai

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"
)

// 供应商错误的类别。调用方用 errors.Is 判定，不解析错误文本。
var (
	// ErrNotConfigured：缺少 Key / BaseURL，无法调用真实供应商。
	ErrNotConfigured = errors.New("模型供应商未配置")
	// ErrTransport：网络层失败（连接被拒、DNS 失败等）。
	ErrTransport = errors.New("模型网络请求失败")
	// ErrTimeout：单次调用超时（客户端超时或 ctx 截止）。
	ErrTimeout = errors.New("模型请求超时")
	// ErrHTTPStatus：供应商返回 4xx/5xx。
	ErrHTTPStatus = errors.New("模型 HTTP 状态异常")
	// ErrBadResponse：响应体不是预期的 JSON 结构。
	ErrBadResponse = errors.New("模型响应不可解析")
	// ErrEmptyReply：供应商返回了空正文（含「思考耗尽输出预算」）。
	ErrEmptyReply = errors.New("模型返回空正文")
	// ErrEmptyPrompt：调用方给了空提示词。
	ErrEmptyPrompt = errors.New("分析提示词为空")
	// ErrPromptTooLarge：提示词超过模块边界。
	ErrPromptTooLarge = errors.New("分析提示词超限")
)

// Error 给错误类别加一段可读细节；errors.Is 仍然命中 Kind。
type Error struct {
	Kind   error
	Detail string
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return e.Kind.Error()
	}
	return e.Kind.Error() + "：" + e.Detail
}

func (e *Error) Unwrap() error { return e.Kind }

// Kind 返回错误类别的稳定标识（写入 HTTP 响应的 error_kind，便于前端与
// 运维区分「未配置 / 超时 / 空回复」，而不是看一句人话猜）。
func Kind(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrNotConfigured):
		return "not_configured"
	case errors.Is(err, ErrTimeout):
		return "timeout"
	case errors.Is(err, ErrEmptyReply):
		return "empty_reply"
	case errors.Is(err, ErrHTTPStatus):
		return "http_status"
	case errors.Is(err, ErrBadResponse):
		return "bad_response"
	case errors.Is(err, ErrTransport):
		return "transport"
	case errors.Is(err, ErrEmptyPrompt):
		return "empty_prompt"
	case errors.Is(err, ErrPromptTooLarge):
		return "prompt_too_large"
	}
	return ""
}

// Request 是一次模型对话请求。
type Request struct {
	System    string
	Prompt    string
	MaxTokens int
}

// Response 是一次模型对话结果。Usage 必须来自供应商计量或显式估算。
type Response struct {
	Text  string
	Usage Usage
}

// Provider 是模型供应商接缝：生产适配器是 OpenAI 兼容 HTTP，未配置 Key
// 时装配 Mock 适配器（显式估算）。两个适配器说明接缝是真实的，
// 而不是为测试临时抽出来的假设接口。
type Provider interface {
	Chat(ctx context.Context, req Request) (Response, error)
	// Model 是模型标识，写入响应与 Token 台账（mock 适配器返回 "mock"）。
	Model() string
}

// Usage 是一次模型调用的用量。Estimated=true 表示数值是估算而非供应商
// 计量；台账、聚合与 API 响应都保留这个标记，不把估算当实测。
type Usage struct {
	PromptTokens     int  `json:"prompt_tokens"`
	CompletionTokens int  `json:"completion_tokens"`
	TotalTokens      int  `json:"total_tokens"`
	Estimated        bool `json:"estimated"`
	// Calls 是产生这些用量的模型调用次数（Mock 也是一次完整调用）。
	Calls int `json:"calls"`
}

// Add 合并两次用量：token 相加，估算标记取并集，调用次数相加。
func (u Usage) Add(o Usage) Usage {
	return Usage{
		PromptTokens:     u.PromptTokens + o.PromptTokens,
		CompletionTokens: u.CompletionTokens + o.CompletionTokens,
		TotalTokens:      u.TotalTokens + o.TotalTokens,
		Estimated:        u.Estimated || o.Estimated,
		Calls:            u.Calls + o.Calls,
	}
}

// normalized 补齐供应商省略的合计与调用次数。
func (u Usage) normalized() Usage {
	if u.TotalTokens == 0 {
		u.TotalTokens = u.PromptTokens + u.CompletionTokens
	}
	if u.Calls == 0 && (u.PromptTokens > 0 || u.CompletionTokens > 0) {
		u.Calls = 1
	}
	return u
}

// DefaultTimeout 是单次模型调用的上限：一个 HTTP 请求最多挂这么久，
// 超时归类为 ErrTimeout，不会把请求拖死。
const DefaultTimeout = 120 * time.Second

// Config 是供应商配置（来自设置与环境变量）。
type Config struct {
	BaseURL  string
	APIKey   string
	Model    string
	Thinking string
	Timeout  time.Duration
}

// withDefaults 补齐调用上限；Thinking 缺省关闭，避免思考过程吃掉输出预算。
func (c Config) withDefaults() Config {
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	if c.Thinking == "" {
		c.Thinking = "disabled"
	}
	return c
}

// Mock 表示这次分析没有可用供应商：没有 Key 或没有 BaseURL。
func (c Config) Mock() bool {
	return strings.TrimSpace(c.APIKey) == "" || strings.TrimSpace(c.BaseURL) == ""
}

// presets 是内置供应商的 BaseURL（与 LLM_PROVIDER 取值一致）。
var presets = map[string]string{
	"glm":      "https://open.bigmodel.cn/api/paas/v4",
	"zai":      "https://api.z.ai/api/paas/v4",
	"deepseek": "https://api.deepseek.com/v1",
	"kimi":     "https://api.moonshot.cn/v1",
	"moonshot": "https://api.moonshot.cn/v1",
	"openai":   "https://api.openai.com/v1",
	"qwen":     "https://dashscope.aliyuncs.com/compatible-mode/v1",
}

// ConfigFromEnv 用环境变量补齐设置里的空缺（设置优先，环境变量兜底）。
func ConfigFromEnv(in Config) Config {
	if in.BaseURL == "" {
		in.BaseURL = os.Getenv("LLM_BASE_URL")
	}
	if in.BaseURL == "" {
		in.BaseURL = presets[os.Getenv("LLM_PROVIDER")]
	}
	if in.Model == "" {
		in.Model = os.Getenv("LLM_MODEL")
	}
	if in.APIKey == "" {
		in.APIKey = os.Getenv("LLM_API_KEY")
	}
	if in.Thinking == "" {
		in.Thinking = os.Getenv("LLM_THINKING")
	}
	return in.withDefaults()
}

// Option 注入适配器的测试接缝。
type Option func(*options)

type options struct {
	doer Doer
}

// WithDoer 用假 HTTP 实现替换生产客户端；测试因此不会联网。
func WithDoer(d Doer) Option {
	return func(o *options) { o.doer = d }
}

// New 按配置选择适配器：无 Key / 无 BaseURL 时用显式 Mock，否则用
// OpenAI 兼容适配器。适配器本身无状态，配置可随设置热更新。
func New(cfg Config, opts ...Option) Provider {
	cfg = cfg.withDefaults()
	if cfg.Mock() {
		return Mock{}
	}
	// *http.Client 的 Do 方法正好满足 Doer：超时是单次调用的硬边界。
	o := options{doer: &http.Client{Timeout: cfg.Timeout}}
	for _, opt := range opts {
		opt(&o)
	}
	return &openAI{cfg: cfg, doer: o.doer}
}

// Doer 是 HTTP 接缝：生产实现是带 Timeout 的 *http.Client；
// 测试注入假实现，不联网、也不等待不可达的供应商。
type Doer interface {
	Do(*http.Request) (*http.Response, error)
}

func transportError(err error) error {
	var ne interface{ Timeout() bool }
	if errors.Is(err, context.DeadlineExceeded) ||
		(errors.As(err, &ne) && ne.Timeout()) {
		return &Error{Kind: ErrTimeout, Detail: err.Error()}
	}
	return &Error{Kind: ErrTransport, Detail: err.Error()}
}

// clip 截断过长文本（错误详情用），不切断 UTF-8 字符。
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n] + "…"
}
