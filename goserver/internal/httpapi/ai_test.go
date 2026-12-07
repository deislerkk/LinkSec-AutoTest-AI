package httpapi

// AI 分析与 Token 台账的装配级测试：用量必须来自模块给出的供应商响应，
// 失败必须可区分，智能体循环必须有真实轮数与硬上限。所有供应商/工具
// 都是假实现，测试不联网、不启动真实扫描、不 sleep。

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"linksec/goserver/internal/ai"
	"linksec/goserver/internal/scanner"
	"linksec/goserver/internal/scanner/scannertest"
)

// stubProvider 是供应商接缝的测试桩：按顺序返回预置响应或错误。
type stubProvider struct {
	model   string
	replies []ai.Response
	errs    []error
	calls   int
}

func (p *stubProvider) Chat(_ context.Context, _ ai.Request) (ai.Response, error) {
	i := p.calls
	p.calls++
	if i < len(p.errs) && p.errs[i] != nil {
		return ai.Response{}, p.errs[i]
	}
	if i < len(p.replies) {
		return p.replies[i], nil
	}
	return ai.Response{}, &ai.Error{Kind: ai.ErrEmptyReply}
}

func (p *stubProvider) Model() string {
	if p.model == "" {
		return "stub-model"
	}
	return p.model
}

// newAIServer 用记录级假后端 + 假扫描引擎装配服务器，可注入假供应商。
func newAIServer(t *testing.T, opts ...Option) (*Server, *recordingBackend) {
	t.Helper()
	engine, _ := scannertest.NewEngine()
	backend := newRecordingBackend()
	all := append([]Option{WithEngine(engine)}, opts...)
	s, err := NewWithBackend(persistenceConfig(t), backend, all...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if err := s.state.Flush(); err != nil {
		t.Fatal(err)
	}
	backend.resetWrites()
	setGovernanceSettings(t, s, map[string]any{"auth_enabled": false})
	return s, backend
}

// TestAIAnalyzeLedgerIsHonest 断言无 Key 时：
//   - 响应标记 model=mock、estimated=true、calls=1；
//   - 台账数字与响应完全一致（不是写死的 234/1993）；
//   - 聚合视图保留 estimated 标记。
func TestAIAnalyzeLedgerIsHonest(t *testing.T) {
	s, _ := newAIServer(t)
	h := s.Handler()

	w := callJSON(t, h, http.MethodPost, "/api/ai/analyze", "",
		map[string]any{"prompt": "检查 SQL 注入与 XSS 风险"}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("analyze = %d %s", w.Code, w.Body.String())
	}
	body := decodeJSON(t, w)
	if body["model"] != "mock" {
		t.Fatalf("model = %v", body["model"])
	}
	usage, _ := body["usage"].(map[string]any)
	if usage["estimated"] != true || usage["calls"] != float64(1) {
		t.Fatalf("usage = %+v", usage)
	}
	promptTokens, completionTokens := usage["prompt_tokens"].(float64), usage["completion_tokens"].(float64)
	totalTokens := usage["total_tokens"].(float64)
	if promptTokens <= 0 || completionTokens <= 0 || totalTokens != promptTokens+completionTokens {
		t.Fatalf("mock 用量不自洽: %+v", usage)
	}

	ledger := s.cols.ledger.List()
	if len(ledger) != 1 {
		t.Fatalf("ledger records = %d, want 1", len(ledger))
	}
	rec := ledger[0]
	if rec["model"] != "mock" || rec["estimated"] != true || intNum(rec["calls"]) != 1 {
		t.Fatalf("台账未如实记录 mock 用量: %+v", rec)
	}
	if intNum(rec["prompt_tokens"]) != int(promptTokens) ||
		intNum(rec["completion_tokens"]) != int(completionTokens) ||
		intNum(rec["total_tokens"]) != int(totalTokens) {
		t.Fatalf("台账与响应用量不一致: rec=%+v usage=%+v", rec, usage)
	}

	w = callJSON(t, h, http.MethodGet, "/api/ai/tokens?scope=task", "", nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("token list = %d %s", w.Code, w.Body.String())
	}
	var rows []map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0]["estimated"] != true || rows[0]["calls"] != float64(1) {
		t.Fatalf("聚合视图丢失估算标记: %+v", rows)
	}
}

// TestAIReportDoesNotMintTokens 断言本地模板渲染不写 Token 台账：
// 旧实现写死 234/1993 并标记 estimated，把模板伪装成模型计量。
func TestAIReportDoesNotMintTokens(t *testing.T) {
	s, _ := newAIServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	run := s.engine.Start(scanner.Request{Target: "127.0.0.1", Profile: "quick_recon"})
	run.Wait(ctx)

	w := callJSON(t, s.Handler(), http.MethodPost, "/api/ai/report/"+run.ID, "", nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("report = %d %s", w.Code, w.Body.String())
	}
	body := decodeJSON(t, w)
	if body["model"] != "local" {
		t.Fatalf("report model = %v, want local", body["model"])
	}
	usage, _ := body["usage"].(map[string]any)
	if usage["estimated"] != false || usage["calls"] != float64(0) ||
		usage["prompt_tokens"] != float64(0) || usage["completion_tokens"] != float64(0) {
		t.Fatalf("本地报告不应有模型用量: %+v", usage)
	}
	if n := len(s.cols.ledger.List()); n != 0 {
		t.Fatalf("本地报告不应写 Token 台账，得到 %d 条", n)
	}
}

// TestAIAnalyzeFailureStatus 断言供应商失败按类别映射状态码，
// 并且失败不写台账（没有可用量可记）。
func TestAIAnalyzeFailureStatus(t *testing.T) {
	cases := []struct {
		name   string
		err    error
		status int
		kind   string
	}{
		{"timeout", &ai.Error{Kind: ai.ErrTimeout, Detail: "deadline"}, http.StatusGatewayTimeout, "timeout"},
		{"not-configured", &ai.Error{Kind: ai.ErrNotConfigured}, http.StatusServiceUnavailable, "not_configured"},
		{"empty-reply", &ai.Error{Kind: ai.ErrEmptyReply}, http.StatusBadGateway, "empty_reply"},
		{"http", &ai.Error{Kind: ai.ErrHTTPStatus, Detail: "HTTP 500"}, http.StatusBadGateway, "http_status"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := newAIServer(t, WithAIProvider(&stubProvider{errs: []error{tc.err}}))
			w := callJSON(t, s.Handler(), http.MethodPost, "/api/ai/analyze", "",
				map[string]any{"prompt": "分析目标"}, nil)
			if w.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.status, w.Body.String())
			}
			body := decodeJSON(t, w)
			if body["error_kind"] != tc.kind {
				t.Fatalf("error_kind = %v, want %s", body["error_kind"], tc.kind)
			}
			if n := len(s.cols.ledger.List()); n != 0 {
				t.Fatalf("失败调用不应记账，得到 %d 条", n)
			}
		})
	}
}

// TestAIOrchestrateSumsProviderUsage 断言多轮编排的用量是各次调用之和，
// 每次调用各记一条台账，且共享同一个 scope_id（按任务聚合）。
func TestAIOrchestrateSumsProviderUsage(t *testing.T) {
	usage := ai.Usage{PromptTokens: 10, CompletionTokens: 20, TotalTokens: 30, Calls: 1}
	reply := func(text string) ai.Response { return ai.Response{Text: text, Usage: usage} }
	cases := []struct {
		mode  string
		calls int
		check func(t *testing.T, body map[string]any)
	}{
		{
			mode: "deep", calls: 2,
			check: func(t *testing.T, body map[string]any) {
				if body["analysis"] == "" || body["review"] == "" {
					t.Fatalf("deep 结果缺少分析/复核: %+v", body)
				}
			},
		},
		{
			mode: "plan-execute", calls: 5,
			check: func(t *testing.T, body map[string]any) {
				if steps, _ := body["steps"].([]any); len(steps) != 5 {
					t.Fatalf("plan-execute steps = %d", len(steps))
				}
			},
		},
		{
			mode: "supervisor", calls: 3,
			check: func(t *testing.T, body map[string]any) {
				if parts, _ := body["parts"].([]any); len(parts) != 3 {
					t.Fatalf("supervisor parts = %d", len(parts))
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			replies := make([]ai.Response, tc.calls)
			for i := range replies {
				replies[i] = reply("结论")
			}
			s, _ := newAIServer(t, WithAIProvider(&stubProvider{replies: replies}))
			w := callJSON(t, s.Handler(), http.MethodPost, "/api/ai/orchestrate", "",
				map[string]any{"goal": "评估 10.0.0.5 的风险", "mode": tc.mode}, nil)
			if w.Code != http.StatusOK {
				t.Fatalf("%s = %d %s", tc.mode, w.Code, w.Body.String())
			}
			body := decodeJSON(t, w)
			tc.check(t, body)
			gotUsage, _ := body["usage"].(map[string]any)
			if gotUsage["total_tokens"] != float64(30*tc.calls) || gotUsage["calls"] != float64(tc.calls) {
				t.Fatalf("usage = %+v, want %d calls", gotUsage, tc.calls)
			}
			if gotUsage["estimated"] != false || body["model"] != "stub-model" {
				t.Fatalf("结果未使用注入供应商: model=%v usage=%+v", body["model"], gotUsage)
			}
			ledger := s.cols.ledger.List()
			if len(ledger) != tc.calls {
				t.Fatalf("ledger records = %d, want %d", len(ledger), tc.calls)
			}
			scope := ledger[0]["scope_id"]
			for _, rec := range ledger {
				if rec["scope_id"] != scope {
					t.Fatalf("编排调用未共享 scope_id: %+v", ledger)
				}
			}
		})
	}
}

// TestAIAgentLoopIsBounded 断言 /api/ai/agent 是真实的有界循环：
// max_iters=1 只跑扫描，默认跑扫描 + 报告；轮数与停止原因如实返回，
// 没有模型调用时用量为零且不是估算。
func TestAIAgentLoopIsBounded(t *testing.T) {
	s, _, _ := newToolTestServer(t)
	h := s.Handler()

	w := callJSON(t, h, http.MethodPost, "/api/ai/agent", "",
		map[string]any{"goal": "扫描 10.0.0.5 并评估风险", "max_iters": 1}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("agent = %d %s", w.Code, w.Body.String())
	}
	body := decodeJSON(t, w)
	if body["iterations"] != float64(1) || body["stopped"] != "max_iterations" || body["success"] != false {
		t.Fatalf("受限循环结果 = %+v", body)
	}
	if calls, _ := body["tool_calls"].([]any); len(calls) != 1 {
		t.Fatalf("max_iters=1 应只有 1 次调用: %+v", body["tool_calls"])
	}
	if body["planner"] != "deterministic" {
		t.Fatalf("planner = %v", body["planner"])
	}
	usage, _ := body["usage"].(map[string]any)
	if usage["calls"] != float64(0) || usage["estimated"] != false || usage["total_tokens"] != float64(0) {
		t.Fatalf("无模型调用时用量应为零: %+v", usage)
	}

	// 默认上限：扫描成功后继续生成报告，迭代数为 2。
	w = callJSON(t, h, http.MethodPost, "/api/ai/agent", "",
		map[string]any{"goal": "扫描 10.0.0.5 并评估风险"}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("agent default = %d %s", w.Code, w.Body.String())
	}
	body = decodeJSON(t, w)
	if body["iterations"] != float64(2) || body["stopped"] != "done" || body["success"] != true {
		t.Fatalf("完整循环结果 = %+v", body)
	}
	calls, _ := body["tool_calls"].([]any)
	if len(calls) != 2 {
		t.Fatalf("完整循环应有 2 次调用: %+v", calls)
	}
	first, _ := calls[0].(map[string]any)
	second, _ := calls[1].(map[string]any)
	if first["tool"] != "nmap_scan" || second["tool"] != "create_report" {
		t.Fatalf("循环顺序异常: %v, %v", first["tool"], second["tool"])
	}
}

// TestAgentRunLoopRecordsRealIterations 断言智能体管理里的运行也走同一个
// 循环模块：recon 只扫描一轮，报告智能体只生成报告一轮。
func TestAgentRunLoopRecordsRealIterations(t *testing.T) {
	s, _, _ := newToolTestServer(t)
	h := s.Handler()

	w := callJSON(t, h, http.MethodPost, "/api/agents/recon/run", "",
		map[string]any{"goal": "scan 10.0.0.5 and report"}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("recon run = %d %s", w.Code, w.Body.String())
	}
	body := decodeJSON(t, w)
	if body["iterations"] != float64(1) || body["stopped"] != "done" || body["success"] != true {
		t.Fatalf("recon run = %+v", body)
	}
}
