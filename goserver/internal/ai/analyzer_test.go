package ai

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// fakeProvider 是供应商接缝的测试实现：按顺序返回预置响应/错误。
type fakeProvider struct {
	model   string
	replies []Response
	errs    []error
	calls   int
	reqs    []Request
}

func (f *fakeProvider) Chat(_ context.Context, req Request) (Response, error) {
	f.reqs = append(f.reqs, req)
	i := f.calls
	f.calls++
	if i < len(f.errs) && f.errs[i] != nil {
		return Response{}, f.errs[i]
	}
	if i < len(f.replies) {
		return f.replies[i], nil
	}
	return Response{}, &Error{Kind: ErrEmptyReply}
}

func (f *fakeProvider) Model() string {
	if f.model == "" {
		return "fake-model"
	}
	return f.model
}

// fakeLedger 记录分析模块给出的台账条目，不做任何加工。
type fakeLedger struct{ entries []Entry }

func (l *fakeLedger) Record(e Entry) { l.entries = append(l.entries, e) }

func testTask() Task {
	return Task{Scope: "task", ScopeID: "scan-1", Title: "渗透分析", Note: "AI 分析", Prompt: "分析目标"}
}

// TestAnalyzeRecordsProviderUsage 断言台账数字、模型与估算标记都来自
// 供应商响应，而不是调用方或 handler 编的常量。
func TestAnalyzeRecordsProviderUsage(t *testing.T) {
	p := &fakeProvider{model: "real-model", replies: []Response{{
		Text:  "结论正文",
		Usage: Usage{PromptTokens: 12, CompletionTokens: 34, TotalTokens: 46, Calls: 1},
	}}}
	ledger := &fakeLedger{}
	res, err := NewAnalyzer(p, ledger).Analyze(context.Background(), testTask())
	if err != nil {
		t.Fatal(err)
	}
	if res.Analysis != "结论正文" || res.Model != "real-model" {
		t.Fatalf("result = %+v", res)
	}
	if res.Usage != (Usage{PromptTokens: 12, CompletionTokens: 34, TotalTokens: 46, Calls: 1}) {
		t.Fatalf("usage = %+v", res.Usage)
	}
	if len(ledger.entries) != 1 {
		t.Fatalf("ledger entries = %d", len(ledger.entries))
	}
	e := ledger.entries[0]
	if e.Scope != "task" || e.ScopeID != "scan-1" || e.Title != "渗透分析" || e.Model != "real-model" {
		t.Fatalf("entry = %+v", e)
	}
	if e.Usage != res.Usage {
		t.Fatalf("台账与响应用量不一致: %+v vs %+v", e.Usage, res.Usage)
	}
	if e.Usage.Estimated {
		t.Fatal("实测用量不应标记估算")
	}
	if len(p.reqs) != 1 || p.reqs[0].MaxTokens != DefaultMaxTokens {
		t.Fatalf("请求参数异常: %+v", p.reqs)
	}
	if !strings.Contains(p.reqs[0].System, "LinkSec·AutoTest AI") {
		t.Fatalf("未使用平台系统提示词: %q", p.reqs[0].System)
	}
}

// TestAnalyzeFailureKinds 断言失败不会被吞成空字符串：四种类别都能用
// errors.Is 区分，且失败不写台账（没有用量可记）。
func TestAnalyzeFailureKinds(t *testing.T) {
	cases := []struct {
		name string
		err  error
		kind string
	}{
		{"not-configured", &Error{Kind: ErrNotConfigured}, "not_configured"},
		{"timeout", &Error{Kind: ErrTimeout}, "timeout"},
		{"empty-reply", &Error{Kind: ErrEmptyReply}, "empty_reply"},
		{"http", &Error{Kind: ErrHTTPStatus, Detail: "HTTP 500"}, "http_status"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ledger := &fakeLedger{}
			_, err := NewAnalyzer(&fakeProvider{errs: []error{tc.err}}, ledger).
				Analyze(context.Background(), testTask())
			if !errors.Is(err, tc.err) {
				t.Fatalf("err = %v, want %v", err, tc.err)
			}
			if Kind(err) != tc.kind {
				t.Fatalf("kind = %q, want %q", Kind(err), tc.kind)
			}
			if len(ledger.entries) != 0 {
				t.Fatalf("失败不应记账: %+v", ledger.entries)
			}
		})
	}
}

// TestAnalyzeMockLedgerIsMarkedEstimated 断言无 Key 时的台账记录带
// estimated=true 与 model=mock，演示数据不会被误读成供应商计量。
func TestAnalyzeMockLedgerIsMarkedEstimated(t *testing.T) {
	ledger := &fakeLedger{}
	a := NewAnalyzer(New(Config{}), ledger)
	res, err := a.Analyze(context.Background(), testTask())
	if err != nil {
		t.Fatal(err)
	}
	if res.Model != "mock" || !res.Usage.Estimated {
		t.Fatalf("mock 结果不诚实: %+v", res)
	}
	if len(ledger.entries) != 1 || !ledger.entries[0].Usage.Estimated || ledger.entries[0].Model != "mock" {
		t.Fatalf("mock 台账不诚实: %+v", ledger.entries)
	}
}

// TestAnalyzeSeamEndToEnd 断言「假 HTTP → 真实适配器 → 分析模块 → 台账」
// 这条链路：用量来自 HTTP 响应，estimated=false。
func TestAnalyzeSeamEndToEnd(t *testing.T) {
	doer := &fakeDoer{status: 200, body: okBody("真实结论", 7, 8)}
	ledger := &fakeLedger{}
	a := NewAnalyzer(New(realConfig(t), WithDoer(doer)), ledger)
	res, err := a.Analyze(context.Background(), testTask())
	if err != nil {
		t.Fatal(err)
	}
	if res.Analysis != "真实结论" || res.Usage.TotalTokens != 15 || res.Usage.Estimated {
		t.Fatalf("result = %+v", res)
	}
	if len(ledger.entries) != 1 || ledger.entries[0].Usage.TotalTokens != 15 {
		t.Fatalf("台账 = %+v", ledger.entries)
	}
}

// TestAnalyzeDeepSumsAndRecordsEachCall 断言深度模式的两轮调用各自记账，
// 返回的用量是两轮之和；第二轮真的拿到了第一轮的正文。
func TestAnalyzeDeepSumsAndRecordsEachCall(t *testing.T) {
	p := &fakeProvider{replies: []Response{
		{Text: "初步分析", Usage: Usage{PromptTokens: 10, CompletionTokens: 20, TotalTokens: 30, Calls: 1}},
		{Text: "复核补充", Usage: Usage{PromptTokens: 30, CompletionTokens: 5, TotalTokens: 35, Calls: 1}},
	}}
	ledger := &fakeLedger{}
	res, err := NewAnalyzer(p, ledger).AnalyzeDeep(context.Background(), testTask())
	if err != nil {
		t.Fatal(err)
	}
	if res.Analysis != "初步分析" || res.Review != "复核补充" {
		t.Fatalf("result = %+v", res)
	}
	want := Usage{PromptTokens: 40, CompletionTokens: 25, TotalTokens: 65, Calls: 2}
	if res.Usage != want {
		t.Fatalf("usage = %+v, want %+v", res.Usage, want)
	}
	if len(ledger.entries) != 2 {
		t.Fatalf("两次调用应各记一条台账: %d", len(ledger.entries))
	}
	if !strings.Contains(ledger.entries[1].Title, "复核") {
		t.Fatalf("复核条目标题 = %q", ledger.entries[1].Title)
	}
	if !strings.Contains(p.reqs[1].Prompt, "初步分析") {
		t.Fatalf("复核提示词未包含初步分析: %q", p.reqs[1].Prompt)
	}
}

// TestAnalyzeDeepKeepsUsageOfCompletedCall 断言第二轮失败时第一轮的真实
// 用量仍然落账（供应商已经计费），同时错误照常返回。
func TestAnalyzeDeepKeepsUsageOfCompletedCall(t *testing.T) {
	first := Usage{PromptTokens: 4, CompletionTokens: 6, TotalTokens: 10, Calls: 1}
	p := &fakeProvider{
		replies: []Response{{Text: "第一轮", Usage: first}},
		errs:    []error{nil, &Error{Kind: ErrTimeout}},
	}
	ledger := &fakeLedger{}
	res, err := NewAnalyzer(p, ledger).AnalyzeDeep(context.Background(), testTask())
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("err = %v", err)
	}
	if res.Analysis != "第一轮" || res.Usage != first {
		t.Fatalf("已发生调用应保留结果与用量: %+v", res)
	}
	if len(ledger.entries) != 1 {
		t.Fatalf("只应为已完成调用记账: %d", len(ledger.entries))
	}
}

// TestAnalyzeRejectsBadPrompt 断言边界在模块内：空提示词与超大提示词
// 不会发到供应商，错误类别可判定。
func TestAnalyzeRejectsBadPrompt(t *testing.T) {
	p := &fakeProvider{}
	a := NewAnalyzer(p, &fakeLedger{})
	if _, err := a.Analyze(context.Background(), Task{Prompt: "  "}); !errors.Is(err, ErrEmptyPrompt) {
		t.Fatalf("err = %v, want ErrEmptyPrompt", err)
	}
	if _, err := a.Analyze(context.Background(), Task{Prompt: strings.Repeat("x", MaxPromptBytes+1)}); !errors.Is(err, ErrPromptTooLarge) {
		t.Fatalf("err = %v, want ErrPromptTooLarge", err)
	}
	if p.calls != 0 {
		t.Fatalf("边界校验前不应调用供应商: %d", p.calls)
	}
}
