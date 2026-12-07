package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"linksec/goserver/internal/scanner"
	"linksec/goserver/internal/scanner/scannertest"
	"linksec/goserver/internal/tools"
)

// fakeToolProvider 是 tools.Provider 的测试适配器：不启动任何 MCP 子进程，
// 因此在 HTTP 测试里也能走完整目录 → 调用器 → 证据链路。
type fakeToolProvider struct {
	mu      sync.Mutex
	tools   []tools.ExternalTool
	servers map[string]bool
	gate    string
	failErr error
	calls   int
}

func newFakeToolProvider() *fakeToolProvider {
	return &fakeToolProvider{
		tools: []tools.ExternalTool{
			{Server: "fake", Tool: "echo", Description: "回显", Parameters: map[string]any{"type": "object"}},
			{Server: "fake", Tool: "big", Description: "大结果"},
		},
		servers: map[string]bool{"fake": true, "locked": true},
	}
}

func (p *fakeToolProvider) ExternalTools() []tools.ExternalTool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]tools.ExternalTool(nil), p.tools...)
}

func (p *fakeToolProvider) ServerExists(server string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.servers[server]
}

func (p *fakeToolProvider) CallExternal(_ context.Context, server, tool string, args json.RawMessage) (tools.ExternalResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	if p.failErr != nil {
		return tools.ExternalResult{}, p.failErr
	}
	if p.gate != "" {
		return tools.ExternalResult{Content: "[门控拒绝] " + p.gate, GateReason: p.gate}, errors.New(p.gate)
	}
	if server == "locked" {
		return tools.ExternalResult{Content: "[门控拒绝] server 未启用", GateReason: "server 未启用"}, errors.New("server 未启用")
	}
	if tool == "big" {
		return tools.ExternalResult{Content: strings.Repeat("x", 60*1024)}, nil
	}
	var a map[string]any
	_ = json.Unmarshal(args, &a)
	return tools.ExternalResult{Content: fmt.Sprintf("echo: %v", a["text"])}, nil
}

func (p *fakeToolProvider) callCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func (p *fakeToolProvider) fail(err error) {
	p.mu.Lock()
	p.failErr = err
	p.mu.Unlock()
}

// newToolTestServer 用假扫描执行器 + 假外部 provider 装配 HTTP 服务。
// 扫描与外部工具都不产生真实进程，测试资源有硬上限。
func newToolTestServer(t *testing.T) (*Server, *recordingBackend, *fakeToolProvider) {
	t.Helper()
	exec := scannertest.NewExecutor(scannertest.DefaultMaxCalls)
	exec.Handle("nmap", func(_ context.Context, cmd scanner.Command) scanner.Output {
		args := strings.Join(cmd.Args, " ")
		switch {
		case strings.Contains(args, "-sn"):
			return scanner.Output{Stdout: "Host: 10.0.0.5 (web.lab)\tStatus: Up"}
		case strings.Contains(args, "--script"):
			return scanner.Output{Stdout: scanTestNSEXML}
		default:
			return scanner.Output{Stdout: scanTestPortXML}
		}
	})
	exec.Handle("nuclei", scannertest.Static(scanner.Output{
		Stdout: "[CVE-2021-44228] [http] [critical] http://10.0.0.5:8080/",
	}))
	engine := scannertest.NewEngineWith([]string{"nmap", "nuclei"}, exec)
	backend := newRecordingBackend()
	s, err := newPersistenceServerWithEngine(t, backend, engine)
	if err != nil {
		t.Fatal(err)
	}
	setGovernanceSettings(t, s, map[string]any{"auth_enabled": false})
	provider := newFakeToolProvider()
	s.toolCatalog.SetProvider(provider)
	return s, backend, provider
}

// TestListAgentTools GET /api/tools：内部 7 项 + 外部目录，无需 MCP 子进程。
func TestListAgentTools(t *testing.T) {
	s, _, _ := newToolTestServer(t)
	w := callJSON(t, s.Handler(), http.MethodGet, "/api/tools", "", nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/tools: %d %s", w.Code, w.Body.String())
	}
	var d struct {
		Internal []map[string]any `json:"internal"`
		External []map[string]any `json:"external"`
		Total    int              `json:"total"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Internal) != 7 {
		t.Fatalf("内部工具应为 7 项，得到 %d", len(d.Internal))
	}
	if len(d.External) != 2 || d.External[0]["name"] != "mcp__fake__big" || d.External[1]["name"] != "mcp__fake__echo" {
		t.Fatalf("外部工具异常: %+v", d.External)
	}
	if d.Total != 9 {
		t.Fatalf("Total 应为 9，得到 %d", d.Total)
	}
	if d.External[0]["source"] != "mcp" || d.External[0]["server"] != "fake" {
		t.Fatalf("外部工具缺少来源字段: %+v", d.External[0])
	}
}

// TestToolsCallInternal 内部工具真正可调：走目录 → 调用器 → 领域实现。
func TestToolsCallInternal(t *testing.T) {
	s, backend, _ := newToolTestServer(t)
	h := s.Handler()

	w := callJSON(t, h, http.MethodPost, "/api/tools/call", "",
		map[string]any{"name": "list_assets"}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("list_assets: %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "资产台账为空") {
		t.Fatalf("list_assets 结果异常: %s", w.Body.String())
	}

	w = callJSON(t, h, http.MethodPost, "/api/tools/call", "",
		map[string]any{"name": "nmap_scan", "args": map[string]any{"target": "10.0.0.5", "profile": "quick_recon"}}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("nmap_scan: %d %s", w.Code, w.Body.String())
	}
	var d struct {
		Content string     `json:"content"`
		Meta    tools.Meta `json:"meta"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(d.Content, "扫描") || d.Meta.Source != tools.SourceInternal || d.Meta.Gated {
		t.Fatalf("nmap_scan 结果异常: %+v", d)
	}
	if len(s.engine.Snapshots()) != 1 {
		t.Fatalf("内部工具应真实启动扫描，得到 %d 个快照", len(s.engine.Snapshots()))
	}

	// 证据是独立记录（tool_evidence），不再写攻击链。
	writes := backend.writeList()
	var evidenceWrites, chainWrites int
	for _, write := range writes {
		switch {
		case strings.HasPrefix(write, "put tool_evidence/"):
			evidenceWrites++
		case strings.HasPrefix(write, "put chains/"):
			chainWrites++
		}
	}
	if evidenceWrites != 2 || chainWrites != 0 {
		t.Fatalf("证据写入异常: evidence=%d chain=%d writes=%v", evidenceWrites, chainWrites, writes)
	}

	w = callJSON(t, h, http.MethodGet, "/api/tools/evidence?tool=nmap_scan", "", nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("evidence: %d %s", w.Code, w.Body.String())
	}
	var ev struct {
		Data  []tools.Evidence `json:"data"`
		Total int              `json:"total"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &ev); err != nil {
		t.Fatal(err)
	}
	if ev.Total != 1 || ev.Data[0].Name != "nmap_scan" || ev.Data[0].Source != tools.SourceInternal {
		t.Fatalf("证据查询异常: %+v", ev)
	}
	if ev.Data[0].ArgsSummary == "" || ev.Data[0].ResultSummary == "" {
		t.Fatalf("证据摘要缺失: %+v", ev.Data[0])
	}
}

// TestAllAdvertisedInternalToolsAreCallable 目录里公布的 7 个内部工具都必须能调，
// 这是候选 #5 的核心断言：不再「广告 7 个，能调 0 个」。
func TestAllAdvertisedInternalToolsAreCallable(t *testing.T) {
	s, _, _ := newToolTestServer(t)
	h := s.Handler()

	w := callJSON(t, h, http.MethodPost, "/api/projects", "", map[string]any{"name": "工具验收项目"}, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create project: %d %s", w.Code, w.Body.String())
	}
	project := decodeJSON(t, w)

	cases := []struct {
		name string
		args map[string]any
		want string
	}{
		{"list_assets", nil, "资产台账"},
		{"nmap_scan", map[string]any{"target": "10.0.0.5", "profile": "quick_recon"}, "扫描"},
	}
	for _, tc := range cases {
		w := callJSON(t, h, http.MethodPost, "/api/tools/call", "",
			map[string]any{"name": tc.name, "args": tc.args}, nil)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), tc.want) {
			t.Fatalf("%s 不可调: %d %s", tc.name, w.Code, w.Body.String())
		}
	}

	scans := s.engine.Snapshots()
	if len(scans) != 1 {
		t.Fatalf("扫描数 = %d, want 1", len(scans))
	}
	scanID := scans[0].ID

	rest := []struct {
		name string
		args map[string]any
		want string
	}{
		{"get_scan", map[string]any{"scan_id": scanID}, "10.0.0.5"},
		{"create_report", map[string]any{"scan_id": scanID}, "渗透测试报告"},
		{"upsert_project_fact", map[string]any{
			"fact_key": "host-10.0.0.5", "category": "target",
			"summary": "发现 Web 服务", "body": "8080/nginx"}, "已写入事实"},
		{"get_facts", map[string]any{}, "host-10.0.0.5"},
		{"record_vulnerability", map[string]any{
			"name": "验收漏洞", "severity": "high", "target": "10.0.0.5",
			"poc": "复现要点", "impact": "影响说明", "remediation": "修复建议"}, "已记录漏洞"},
	}
	for _, tc := range rest {
		w := callJSON(t, h, http.MethodPost, "/api/tools/call", "",
			map[string]any{"name": tc.name, "args": tc.args}, nil)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), tc.want) {
			t.Fatalf("%s 不可调: %d %s", tc.name, w.Code, w.Body.String())
		}
	}
	if _, ok := project["id"].(string); !ok {
		t.Fatalf("项目创建响应异常: %v", project)
	}
	if len(s.engine.Vulns()) != 1 || s.engine.Vulns()[0].Name != "验收漏洞" {
		t.Fatalf("record_vulnerability 未落库: %+v", s.engine.Vulns())
	}

	w = callJSON(t, h, http.MethodGet, "/api/tools/evidence?limit=20", "", nil, nil)
	var ev struct {
		Total int `json:"total"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &ev); err != nil {
		t.Fatal(err)
	}
	if ev.Total < 7 {
		t.Fatalf("7 次内部工具调用都应留证据，得到 %d", ev.Total)
	}
}

// TestToolsCallExternal 外部工具经同一入口、同一证据表执行。
func TestToolsCallExternal(t *testing.T) {
	s, _, provider := newToolTestServer(t)
	h := s.Handler()

	w := callJSON(t, h, http.MethodPost, "/api/tools/call", "",
		map[string]any{"name": "mcp__fake__echo", "args": map[string]any{"text": "hi"}, "conversation_id": "conv-1"}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("external echo: %d %s", w.Code, w.Body.String())
	}
	var d struct {
		Content string     `json:"content"`
		Meta    tools.Meta `json:"meta"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.Content != "echo: hi" || d.Meta.Gated || d.Meta.Source != tools.SourceMCP ||
		d.Meta.Server != "fake" || d.Meta.Tool != "echo" {
		t.Fatalf("外部调用结果异常: %+v", d)
	}
	if provider.callCount() != 1 {
		t.Fatalf("provider calls = %d", provider.callCount())
	}

	// 未启用 server：目录里解析得到，适配器给出确定性门控原因。
	w = callJSON(t, h, http.MethodPost, "/api/tools/call", "",
		map[string]any{"name": "mcp__locked__echo", "conversation_id": "conv-2"}, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"gated":true`) {
		t.Fatalf("门控调用应 200 + gated: %d %s", w.Code, w.Body.String())
	}
	var g struct {
		Meta tools.Meta `json:"meta"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &g)
	if !g.Meta.Gated || !strings.Contains(g.Meta.GateReason, "未启用") {
		t.Fatalf("门控原因异常: %+v", g.Meta)
	}

	w = callJSON(t, h, http.MethodGet, "/api/tools/evidence?gated=true", "", nil, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"gated":true`) {
		t.Fatalf("门控证据缺失: %d %s", w.Code, w.Body.String())
	}
}

// TestToolsCallExecutionFailure 适配器/领域执行失败是 502，不是门控拒绝。
func TestToolsCallExecutionFailure(t *testing.T) {
	s, _, provider := newToolTestServer(t)
	h := s.Handler()

	provider.fail(errors.New("连接被重置"))
	w := callJSON(t, h, http.MethodPost, "/api/tools/call", "",
		map[string]any{"name": "mcp__fake__echo"}, nil)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("外部执行失败应 502，得到 %d %s", w.Code, w.Body.String())
	}

	// 内部工具错误同样走执行失败分支（工具已尝试执行）。
	w = callJSON(t, h, http.MethodPost, "/api/tools/call", "",
		map[string]any{"name": "get_scan", "args": map[string]any{"scan_id": "missing"}}, nil)
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "扫描不存在") {
		t.Fatalf("内部执行失败应 502: %d %s", w.Code, w.Body.String())
	}

	w = callJSON(t, h, http.MethodGet, "/api/tools/evidence?gated=false", "", nil, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"gated":false`) {
		t.Fatalf("失败调用应留非门控证据: %d %s", w.Code, w.Body.String())
	}
}

// TestToolsCallUnknownTool 未知工具是调用方错误（400），但证据仍留痕。
func TestToolsCallUnknownTool(t *testing.T) {
	s, backend, _ := newToolTestServer(t)
	w := callJSON(t, s.Handler(), http.MethodPost, "/api/tools/call", "",
		map[string]any{"name": "does_not_exist"}, nil)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("未知工具应 400，得到 %d %s", w.Code, w.Body.String())
	}
	var d struct {
		Error string     `json:"error"`
		Meta  tools.Meta `json:"meta"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &d)
	if !strings.Contains(d.Error, "未知工具") || !d.Meta.Gated {
		t.Fatalf("未知工具响应异常: %+v", d)
	}
	var found bool
	for _, write := range backend.writeList() {
		if strings.HasPrefix(write, "put tool_evidence/") {
			found = true
		}
	}
	if !found {
		t.Fatalf("未知工具调用也应留证据: %v", backend.writeList())
	}
}

// TestRunAgentUsesCatalog 智能体白名单经目录翻译后由调用器执行：
// recon 可扫描，空白名单的 reporter 不放行扫描，只生成报告。
func TestRunAgentUsesCatalog(t *testing.T) {
	s, _, _ := newToolTestServer(t)
	h := s.Handler()

	w := callJSON(t, h, http.MethodPost, "/api/agents/recon/run", "",
		map[string]any{"goal": "scan 10.0.0.5 and report"}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("recon run: %d %s", w.Code, w.Body.String())
	}
	var run struct {
		Success   bool             `json:"success"`
		ToolCalls []map[string]any `json:"tool_calls"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &run); err != nil {
		t.Fatal(err)
	}
	if !run.Success || len(run.ToolCalls) != 1 || run.ToolCalls[0]["tool"] != "nmap_scan" {
		t.Fatalf("recon 工具调用异常: %+v", run)
	}
	if len(s.engine.Snapshots()) != 1 {
		t.Fatalf("recon 应真实启动扫描，得到 %d", len(s.engine.Snapshots()))
	}

	// reporter 的 tools 是空数组：目录只放行通用工具，绝不隐藏地解锁扫描。
	w = callJSON(t, h, http.MethodPost, "/api/agents/reporter/run", "",
		map[string]any{"goal": "summarize 10.0.0.5"}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("reporter run: %d %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &run); err != nil {
		t.Fatal(err)
	}
	if len(run.ToolCalls) != 1 || run.ToolCalls[0]["tool"] != "create_report" {
		t.Fatalf("reporter 不应解锁扫描: %+v", run.ToolCalls)
	}
	if len(s.engine.Snapshots()) != 1 {
		t.Fatalf("reporter 不应新建扫描，得到 %d", len(s.engine.Snapshots()))
	}

	var ev struct {
		Data []tools.Evidence `json:"data"`
	}
	w = callJSON(t, h, http.MethodGet, "/api/tools/evidence?limit=50", "", nil, nil)
	if err := json.Unmarshal(w.Body.Bytes(), &ev); err != nil {
		t.Fatal(err)
	}
	var recon, reporter int
	for _, item := range ev.Data {
		switch item.Actor {
		case "recon":
			recon++
		case "reporter":
			reporter++
		}
	}
	if recon != 1 || reporter != 1 {
		t.Fatalf("智能体调用证据异常: recon=%d reporter=%d data=%+v", recon, reporter, ev.Data)
	}
}
