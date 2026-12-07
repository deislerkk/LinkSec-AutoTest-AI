package ai

// 供应商适配器测试：全部注入假 Doer / 假 Provider，不联网、不 sleep、
// 不依赖外部 LLM。测试只断言接缝两端的契约：请求形状、用量来源、错误类别。

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

// fakeDoer 是 HTTP 接缝的测试实现：返回预置响应或错误，记录最后一次请求。
type fakeDoer struct {
	status int
	body   string
	err    error
	req    *http.Request
	input  string
}

func (f *fakeDoer) Do(req *http.Request) (*http.Response, error) {
	f.req = req
	if f.err != nil {
		return nil, f.err
	}
	if req.Body != nil {
		blob, _ := io.ReadAll(req.Body)
		f.input = string(blob)
	}
	return &http.Response{
		StatusCode: f.status,
		Body:       io.NopCloser(strings.NewReader(f.body)),
		Header:     make(http.Header),
	}, nil
}

func okBody(content string, prompt, completion int) string {
	return fmt.Sprintf(`{"choices":[{"message":{"content":%q}}],"usage":{"prompt_tokens":%d,"completion_tokens":%d,"total_tokens":%d}}`,
		content, prompt, completion, prompt+completion)
}

func realConfig(t *testing.T) Config {
	t.Helper()
	return Config{
		BaseURL: "http://llm.test/v1", APIKey: "test-key", Model: "test-model",
		Thinking: "disabled", Timeout: DefaultTimeout,
	}
}

// TestNewSelectsMockWithoutConfiguration 断言「未配置」是显式的 mock 适配器，
// 而不是一个会返回空字符串的真实适配器。
func TestNewSelectsMockWithoutConfiguration(t *testing.T) {
	for _, cfg := range []Config{
		{},
		{APIKey: "key-without-base-url"},
		{BaseURL: "http://llm.test/v1"},
	} {
		p := New(cfg)
		if _, ok := p.(Mock); !ok {
			t.Fatalf("cfg=%+v 应选中 Mock，得到 %T", cfg, p)
		}
		if p.Model() != "mock" {
			t.Fatalf("mock model = %q", p.Model())
		}
	}
	if p := New(realConfig(t)); p.Model() != "test-model" {
		t.Fatalf("real model = %q", p.Model())
	}
}

// TestOpenAIAdapterReturnsProviderUsage 断言实测用量原样返回：
// estimated=false、调用次数 1、token 数来自供应商 JSON。
func TestOpenAIAdapterReturnsProviderUsage(t *testing.T) {
	doer := &fakeDoer{status: 200, body: okBody("分析结论", 12, 34)}
	p := New(realConfig(t), WithDoer(doer))

	resp, err := p.Chat(context.Background(), Request{System: "sys", Prompt: "prompt", MaxTokens: 256})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Text != "分析结论" {
		t.Fatalf("text = %q", resp.Text)
	}
	if resp.Usage.PromptTokens != 12 || resp.Usage.CompletionTokens != 34 || resp.Usage.TotalTokens != 46 {
		t.Fatalf("usage = %+v", resp.Usage)
	}
	if resp.Usage.Estimated || resp.Usage.Calls != 1 {
		t.Fatalf("实测用量不应标记估算: %+v", resp.Usage)
	}
	if doer.req == nil || doer.req.URL.Path != "/v1/chat/completions" {
		t.Fatalf("请求路径异常: %+v", doer.req)
	}
	if got := doer.req.Header.Get("Authorization"); got != "Bearer test-key" {
		t.Fatalf("Authorization = %q", got)
	}
	for _, want := range []string{`"model":"test-model"`, `"max_tokens":256`, `"role":"system"`, `"role":"user"`} {
		if !strings.Contains(doer.input, want) {
			t.Fatalf("请求体缺少 %s：%s", want, doer.input)
		}
	}
}

// TestOpenAIAdapterClassifiesFailures 断言每种失败都有稳定类别：
// 未配置 / 超时 / HTTP / 解析 / 空回复 不会被压成同一个错误。
func TestOpenAIAdapterClassifiesFailures(t *testing.T) {
	cases := []struct {
		name string
		doer *fakeDoer
		cfg  func(*Config)
		want error
		kind string
	}{
		{name: "not-configured", doer: &fakeDoer{}, cfg: func(c *Config) { c.APIKey = "" }, want: ErrNotConfigured, kind: "not_configured"},
		{name: "timeout", doer: &fakeDoer{err: &net.DNSError{IsTimeout: true, Err: "i/o timeout"}}, want: ErrTimeout, kind: "timeout"},
		{name: "http-status", doer: &fakeDoer{status: 401, body: `{"error":"unauthorized"}`}, want: ErrHTTPStatus, kind: "http_status"},
		{name: "bad-json", doer: &fakeDoer{status: 200, body: `not json`}, want: ErrBadResponse, kind: "bad_response"},
		{name: "empty-reply", doer: &fakeDoer{status: 200, body: `{"choices":[{"message":{"content":"","reasoning_content":"thinking..."}}]}`}, want: ErrEmptyReply, kind: "empty_reply"},
		{name: "no-choices", doer: &fakeDoer{status: 200, body: `{"choices":[]}`}, want: ErrEmptyReply, kind: "empty_reply"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := realConfig(t)
			if tc.cfg != nil {
				tc.cfg(&cfg)
			}
			p := New(cfg, WithDoer(tc.doer))
			if tc.name == "not-configured" {
				// New 在缺 Key 时装配 Mock；这里直接构造适配器，断言防御性错误。
				p = &openAI{cfg: cfg, doer: tc.doer}
			}
			out, err := p.Chat(context.Background(), Request{Prompt: "prompt"})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if out.Text != "" || out.Usage != (Usage{}) {
				t.Fatalf("失败不应带结果: %+v", out)
			}
			if Kind(err) != tc.kind {
				t.Fatalf("Kind = %q, want %q", Kind(err), tc.kind)
			}
		})
	}
}

// TestOpenAIAdapterEstimatesWhenVendorOmitsUsage 断言供应商不返回 usage
// 时不会被当成「实测为 0」：模块给出估算并标记 estimated。
func TestOpenAIAdapterEstimatesWhenVendorOmitsUsage(t *testing.T) {
	doer := &fakeDoer{status: 200, body: `{"choices":[{"message":{"content":"只有正文"}}]}`}
	p := New(realConfig(t), WithDoer(doer))
	resp, err := p.Chat(context.Background(), Request{System: "sys", Prompt: "一段足够长的提示词"})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Usage.Estimated || resp.Usage.Calls != 1 || resp.Usage.TotalTokens == 0 {
		t.Fatalf("缺少 usage 时应估算而不是报零: %+v", resp.Usage)
	}
	if resp.Usage.TotalTokens != resp.Usage.PromptTokens+resp.Usage.CompletionTokens {
		t.Fatalf("估算用量不自洽: %+v", resp.Usage)
	}
}

// TestOpenAIAdapterRespectsPromptGuard 断言空提示词在适配器层也被拒绝。
func TestOpenAIAdapterRespectsPromptGuard(t *testing.T) {
	p := New(realConfig(t), WithDoer(&fakeDoer{status: 200}))
	if _, err := p.Chat(context.Background(), Request{Prompt: "   "}); !errors.Is(err, ErrEmptyPrompt) {
		t.Fatalf("err = %v, want ErrEmptyPrompt", err)
	}
}

// TestMockAdapterIsHonest 断言 mock 适配器自己声明 estimated 与 model，
// 并且用量与输出文本长度相关（不是魔法常量 234/1993）。
func TestMockAdapterIsHonest(t *testing.T) {
	p := New(Config{})
	resp, err := p.Chat(context.Background(), Request{System: "sys", Prompt: longPrompt("检索 XSS 与 SQL 注入风险")})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resp.Text, "模拟模式") {
		t.Fatalf("mock 文本未标注模拟模式: %s", resp.Text)
	}
	if !resp.Usage.Estimated || resp.Usage.Calls != 1 {
		t.Fatalf("mock 用量必须标记估算: %+v", resp.Usage)
	}
	if resp.Usage.TotalTokens != resp.Usage.PromptTokens+resp.Usage.CompletionTokens || resp.Usage.TotalTokens == 0 {
		t.Fatalf("mock 用量不自洽: %+v", resp.Usage)
	}
	if resp.Usage.TotalTokens == 234+1993 {
		t.Fatal("mock 用量不应是伪造的固定值")
	}
	small, _ := p.Chat(context.Background(), Request{Prompt: "短"})
	if small.Usage.PromptTokens >= resp.Usage.PromptTokens {
		t.Fatalf("估算应随提示词长度变化: small=%d long=%d", small.Usage.PromptTokens, resp.Usage.PromptTokens)
	}
}

func longPrompt(s string) string {
	return strings.Repeat(s+"；", 8)
}

// TestConfigFromEnv 断言设置优先、环境变量兜底、供应商预设生效。
func TestConfigFromEnv(t *testing.T) {
	t.Setenv("LLM_PROVIDER", "deepseek")
	t.Setenv("LLM_BASE_URL", "")
	t.Setenv("LLM_MODEL", "env-model")
	t.Setenv("LLM_API_KEY", "env-key")
	t.Setenv("LLM_THINKING", "")

	cfg := ConfigFromEnv(Config{})
	if cfg.BaseURL != presets["deepseek"] || cfg.Model != "env-model" || cfg.APIKey != "env-key" {
		t.Fatalf("env 兜底失败: %+v", cfg)
	}
	if cfg.Thinking != "disabled" || cfg.Timeout != DefaultTimeout {
		t.Fatalf("默认值缺失: %+v", cfg)
	}

	// 设置值优先于环境变量。
	cfg = ConfigFromEnv(Config{BaseURL: "http://settings.test/v1", Model: "settings-model", APIKey: "settings-key"})
	if cfg.BaseURL != "http://settings.test/v1" || cfg.Model != "settings-model" || cfg.APIKey != "settings-key" {
		t.Fatalf("设置未优先: %+v", cfg)
	}
}

// TestUsageAddKeepsEstimateFlag 断言合并用量时估算标记取并集，
// 混合来源的聚合不会被当成实测。
func TestUsageAddKeepsEstimateFlag(t *testing.T) {
	measured := Usage{PromptTokens: 10, CompletionTokens: 20, TotalTokens: 30, Calls: 1}
	estimated := Usage{PromptTokens: 1, CompletionTokens: 2, TotalTokens: 3, Estimated: true, Calls: 1}
	got := measured.Add(estimated)
	if got.PromptTokens != 11 || got.CompletionTokens != 22 || got.TotalTokens != 33 || got.Calls != 2 {
		t.Fatalf("add = %+v", got)
	}
	if !got.Estimated {
		t.Fatal("估算标记丢失：混合用量不能标记为实测")
	}
}
