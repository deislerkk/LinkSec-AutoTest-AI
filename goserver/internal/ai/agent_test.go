package ai

// 智能体循环测试：注入假工具与取消上下文，不启动扫描、不联网、不 sleep；
// 断言真实轮数、停止原因与「失败即停」的观察驱动行为。

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type fakeTools struct {
	calls   []string
	args    []map[string]any
	outcome map[string]ToolOutcome
	errs    map[string]error
}

func (f *fakeTools) Call(_ context.Context, name string, args map[string]any) (ToolOutcome, error) {
	f.calls = append(f.calls, name)
	f.args = append(f.args, args)
	return f.outcome[name], f.errs[name]
}

func baseGoal() Goal {
	return Goal{Text: "扫描 10.0.0.5 并评估风险", Target: "10.0.0.5", Profile: "quick_recon", Report: true}
}

// TestAgentRunsScanThenReport 断言循环真的执行两步：扫描成功后生成报告，
// 迭代数是 2（不再谎报 1），用量为 0（没有模型调用）。
func TestAgentRunsScanThenReport(t *testing.T) {
	tools := &fakeTools{outcome: map[string]ToolOutcome{
		"nmap_scan":     {Summary: "扫描 scan-1 完成：主机 1 台"},
		"create_report": {Summary: "报告已生成"},
	}}
	run, err := NewAgent(tools).Run(context.Background(), baseGoal())
	if err != nil {
		t.Fatal(err)
	}
	if !run.Success || run.Iterations != 2 || run.Stopped != "done" {
		t.Fatalf("run = %+v", run)
	}
	if strings.Join(tools.calls, ",") != "nmap_scan,create_report" {
		t.Fatalf("calls = %v", tools.calls)
	}
	if tools.args[0]["target"] != "10.0.0.5" || tools.args[1]["scan_id"] != "latest" {
		t.Fatalf("args = %+v", tools.args)
	}
	if run.Usage != (Usage{}) {
		t.Fatalf("无模型调用时用量应为零: %+v", run.Usage)
	}
	if !strings.Contains(run.Analysis, "2 轮") || !strings.Contains(run.Analysis, "成功") {
		t.Fatalf("analysis = %q", run.Analysis)
	}
}

// TestAgentStopsOnToolFailure 断言扫描失败后不会继续生成报告：
// 停止原因是 tool_failed，轮数为 1，结论点名失败工具。
func TestAgentStopsOnToolFailure(t *testing.T) {
	tools := &fakeTools{outcome: map[string]ToolOutcome{
		"nmap_scan": {Summary: "工具缺失：nmap", IsError: true},
	}}
	run, err := NewAgent(tools).Run(context.Background(), baseGoal())
	if err != nil {
		t.Fatal(err)
	}
	if run.Success || run.Iterations != 1 || run.Stopped != "tool_failed" {
		t.Fatalf("run = %+v", run)
	}
	if strings.Join(tools.calls, ",") != "nmap_scan" {
		t.Fatalf("失败后不应继续: %v", tools.calls)
	}
	if !strings.Contains(run.Analysis, "nmap_scan") || !strings.Contains(run.Analysis, "失败") {
		t.Fatalf("analysis = %q", run.Analysis)
	}
}

// TestAgentStopsOnGate 断言被门控拒绝也是失败即停，不消耗后续轮数。
func TestAgentStopsOnGate(t *testing.T) {
	tools := &fakeTools{outcome: map[string]ToolOutcome{
		"nmap_scan": {Summary: "工具未在智能体白名单中放行", Gated: true},
	}}
	run, err := NewAgent(tools).Run(context.Background(), baseGoal())
	if err != nil {
		t.Fatal(err)
	}
	if run.Success || run.Stopped != "tool_failed" || run.Iterations != 1 {
		t.Fatalf("run = %+v", run)
	}
	if !strings.Contains(run.Analysis, "门控") {
		t.Fatalf("analysis = %q", run.Analysis)
	}
}

// TestAgentHonorsIterationLimit 断言轮数上限是硬边界：max_iters=1 时
// 只执行扫描，报告步骤不执行，停止原因如实说明。
func TestAgentHonorsIterationLimit(t *testing.T) {
	goal := baseGoal()
	goal.MaxIterations = 1
	tools := &fakeTools{outcome: map[string]ToolOutcome{
		"nmap_scan":     {Summary: "ok"},
		"create_report": {Summary: "ok"},
	}}
	run, err := NewAgent(tools).Run(context.Background(), goal)
	if err != nil {
		t.Fatal(err)
	}
	if run.Success || run.Iterations != 1 || run.Stopped != "max_iterations" {
		t.Fatalf("run = %+v", run)
	}
	if !strings.Contains(run.Analysis, "轮数上限") {
		t.Fatalf("analysis = %q", run.Analysis)
	}
}

// TestAgentClampsIterationLimit 断言调用方给再大的上限也不会突破模块边界。
func TestAgentClampsIterationLimit(t *testing.T) {
	goal := baseGoal()
	goal.MaxIterations = 10_000
	tools := &fakeTools{outcome: map[string]ToolOutcome{
		"nmap_scan":     {Summary: "ok"},
		"create_report": {Summary: "ok"},
	}}
	run, err := NewAgent(tools).Run(context.Background(), goal)
	if err != nil {
		t.Fatal(err)
	}
	if run.Iterations != 2 || !run.Success {
		t.Fatalf("run = %+v", run)
	}
	if MaxIterations > 16 {
		t.Fatalf("循环上限过大：%d", MaxIterations)
	}
}

// TestAgentPlanRespectsWhitelist 断言白名单是计划边界：未放行的扫描
// 不会排进计划，因此不会产生注定被门控的调用。
func TestAgentPlanRespectsWhitelist(t *testing.T) {
	goal := baseGoal()
	goal.Allowed = []string{"create_report"}
	goal.Report = true
	tools := &fakeTools{outcome: map[string]ToolOutcome{
		"create_report": {Summary: "ok"},
	}}
	run, err := NewAgent(tools).Run(context.Background(), goal)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(tools.calls, ",") != "create_report" || run.Iterations != 1 || !run.Success {
		t.Fatalf("run = %+v calls=%v", run, tools.calls)
	}
}

// TestAgentNoPlan 断言白名单什么都没有时不执行任何调用，也不谎报成功。
func TestAgentNoPlan(t *testing.T) {
	goal := baseGoal()
	goal.Allowed = []string{"get_scan"}
	goal.Report = false
	tools := &fakeTools{}
	run, err := NewAgent(tools).Run(context.Background(), goal)
	if err != nil {
		t.Fatal(err)
	}
	if run.Success || run.Iterations != 0 || run.Stopped != "no_plan" || len(tools.calls) != 0 {
		t.Fatalf("run = %+v calls=%v", run, tools.calls)
	}
}

// TestAgentCanceledContext 断言请求取消后循环立即停下。
func TestAgentCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tools := &fakeTools{outcome: map[string]ToolOutcome{"nmap_scan": {Summary: "ok"}}}
	run, err := NewAgent(tools).Run(ctx, baseGoal())
	if err != nil {
		t.Fatal(err)
	}
	if run.Stopped != "canceled" || run.Iterations != 0 || len(tools.calls) != 0 {
		t.Fatalf("run = %+v calls=%v", run, tools.calls)
	}
}

// TestAgentRequiresTools 断言装配错误是可判定的 error，不是静默成功。
func TestAgentRequiresTools(t *testing.T) {
	if _, err := NewAgent(nil).Run(context.Background(), baseGoal()); !errors.Is(err, ErrNoTools) {
		t.Fatalf("err = %v", err)
	}
}

// TestAgentToolErrorIsObservation 断言接缝返回的 error 被记录成观察结果，
// 循环仍然返回结构化 AgentRun（HTTP 层照常写 200 + success=false）。
func TestAgentToolErrorIsObservation(t *testing.T) {
	tools := &fakeTools{errs: map[string]error{"nmap_scan": &Error{Kind: ErrTimeout}}}
	run, err := NewAgent(tools).Run(context.Background(), baseGoal())
	if err != nil {
		t.Fatalf("工具失败不应变成模块错误: %v", err)
	}
	if run.Success || run.Calls[0].Error == "" || !strings.Contains(run.Analysis, "失败") {
		t.Fatalf("run = %+v", run)
	}
}
