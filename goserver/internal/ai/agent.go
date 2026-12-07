package ai

// 智能体循环：有界轮数、工具经 Tools 接缝、观察驱动的停止条件。
// 它不假装自己是 LLM 规划器：步骤由确定性计划给出（扫描 → 报告），
// 每一步的真实结果决定是否继续。工具失败/被门控即停，迭代数是真实
// 执行过的轮数，不是常量 1。

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// 智能体循环的资源边界：一个 HTTP 请求最多跑这么多轮工具调用。
// max_iters 由调用方给出，但不能突破 MaxIterations；测试会断言这一点。
const (
	DefaultMaxIterations = 4
	MaxIterations        = 8
)

// ErrNoTools：装配错误（没有注入工具接缝），不是工具执行失败。
var ErrNoTools = errors.New("智能体缺少工具接缝")

// Tools 是智能体循环的工具执行接缝。生产实现是 tools.Invoker 适配器，
// 门控/预算/超时/截断/证据仍由调用器施加；测试注入假工具，
// 循环不会启动真实扫描或外部进程。
type Tools interface {
	Call(ctx context.Context, name string, args map[string]any) (ToolOutcome, error)
}

// ToolOutcome 是一次工具调用的观察结果。
type ToolOutcome struct {
	// Summary 是结果摘要（写入循环轨迹与分析结论）。
	Summary string
	// Gated 表示调用被门控拒绝（未执行）；IsError 表示执行失败。
	Gated   bool
	IsError bool
	// Details 是调用方自定义的完整记录（HTTP 适配器回填 tool_calls 字段）；
	// 循环只透传，不解释。
	Details map[string]any
}

// Goal 是一次智能体运行的目标。
type Goal struct {
	// Text 是原始目标（写进分析结论与审计）。
	Text string
	// Target / Profile 是扫描步骤的参数（由调用方从目标解析）。
	Target  string
	Profile string
	// Allowed 是工具白名单（目录工具名）；nil 表示不限制。
	Allowed []string
	// Report 在中途没有失败时追加一步报告生成；是否报告由智能体职责决定。
	Report bool
	// MaxIterations 覆盖默认轮数上限（仍受 MaxIterations 约束）。
	MaxIterations int
}

// step 是确定性计划中的一步（计划是模块内部细节，不对外暴露）。
type step struct {
	Tool string
	Args map[string]any
}

// Call 是一次真实执行过的工具调用。
type Call struct {
	Tool    string
	Args    map[string]any
	Outcome ToolOutcome
	// Error 是工具接缝返回的错误（与 Outcome.IsError 互补：前者是调用器
	// 失败，后者是工具自身报告失败）。
	Error string
}

// AgentRun 是一次循环的结果。Iterations 是真实执行轮数，Stopped 说明
// 循环为什么停下（done / tool_failed / max_iterations / canceled / no_plan）。
type AgentRun struct {
	Success    bool
	Iterations int
	Calls      []Call
	Analysis   string
	Stopped    string
	Usage      Usage
}

// Agent 是自主工具循环模块。它拥有步骤顺序与停止条件，不拥有工具策略。
type Agent struct {
	tools Tools
}

// NewAgent 装配循环。tools 为 nil 时 Run 返回 ErrNoTools。
func NewAgent(tools Tools) *Agent { return &Agent{tools: tools} }

// Run 执行确定性计划：扫描 → （未失败且要求报告时）生成报告。
// 工具失败、被门控或 ctx 取消失败即停；轮数上限是硬边界。
// 工具失败是观察结果，不返回 error（调用方照常写 200 + success=false）。
func (a *Agent) Run(ctx context.Context, goal Goal) (AgentRun, error) {
	steps := plan(goal)
	run := AgentRun{Calls: []Call{}, Stopped: "done"}
	if len(steps) == 0 {
		run.Stopped = "no_plan"
		run.Analysis = "白名单未放行扫描或报告工具，未执行任何调用。"
		return run, nil
	}
	if a.tools == nil {
		return AgentRun{}, ErrNoTools
	}
	limit := goal.MaxIterations
	if limit <= 0 {
		limit = DefaultMaxIterations
	}
	if limit > MaxIterations {
		limit = MaxIterations
	}

	for _, step := range steps {
		if ctx.Err() != nil {
			run.Stopped = "canceled"
			break
		}
		if run.Iterations >= limit {
			run.Stopped = "max_iterations"
			break
		}
		outcome, err := a.tools.Call(ctx, step.Tool, step.Args)
		call := Call{Tool: step.Tool, Args: step.Args, Outcome: outcome}
		if err != nil {
			call.Error = err.Error()
		}
		run.Calls = append(run.Calls, call)
		run.Iterations++
		if err != nil || outcome.Gated || outcome.IsError {
			run.Stopped = "tool_failed"
			break
		}
	}
	run.Success = run.Stopped == "done" && len(run.Calls) > 0
	run.Analysis = describeRun(goal, run)
	return run, nil
}

// plan 把目标翻译成工具步骤。白名单是硬边界：未放行的工具不会排进计划，
// 因此不会制造「必然被门控」的空调用。
func plan(goal Goal) []step {
	steps := []step{}
	if allows(goal.Allowed, "nmap_scan") {
		profile := goal.Profile
		if profile == "" {
			profile = "quick_recon"
		}
		target := goal.Target
		if target == "" {
			target = "127.0.0.1"
		}
		steps = append(steps, step{
			Tool: "nmap_scan",
			Args: map[string]any{"target": target, "profile": profile},
		})
	}
	if goal.Report && allows(goal.Allowed, "create_report") {
		steps = append(steps, step{
			Tool: "create_report",
			Args: map[string]any{"scan_id": "latest"},
		})
	}
	return steps
}

func allows(allowed []string, name string) bool {
	if allowed == nil {
		return true
	}
	for _, n := range allowed {
		if n == name {
			return true
		}
	}
	return false
}

// describeRun 用真实调用结果生成结论：成功与失败都点名到工具，
// 不写「已完成分析」这类没有证据支撑的话。
func describeRun(goal Goal, run AgentRun) string {
	subject := clip(strings.TrimSpace(goal.Text), 60)
	var b strings.Builder
	if subject != "" {
		b.WriteString("目标：")
		b.WriteString(subject)
		b.WriteString("；")
	}
	if len(run.Calls) == 0 {
		if run.Stopped == "canceled" {
			b.WriteString("请求已取消，未执行工具调用。")
		} else {
			b.WriteString("未执行任何工具调用。")
		}
		return b.String()
	}
	b.WriteString(fmt.Sprintf("已执行 %d 轮工具调用：", run.Iterations))
	parts := make([]string, 0, len(run.Calls))
	for _, c := range run.Calls {
		parts = append(parts, c.Tool+" "+callVerdict(c))
	}
	b.WriteString(strings.Join(parts, "；"))
	b.WriteString("。")
	switch run.Stopped {
	case "tool_failed":
		last := run.Calls[len(run.Calls)-1]
		b.WriteString("循环在 " + last.Tool + " 处停止（失败或被门控），未继续后续步骤。")
		if last.Outcome.Summary != "" {
			b.WriteString("原因：" + clip(last.Outcome.Summary, 160))
		} else if last.Error != "" {
			b.WriteString("原因：" + clip(last.Error, 160))
		}
	case "max_iterations":
		b.WriteString(fmt.Sprintf("达到轮数上限（%d），计划中的后续步骤未执行。", run.Iterations))
	case "canceled":
		b.WriteString("请求取消，循环提前结束。")
	}
	b.WriteString("结论以工具证据为准（GET /api/tools/evidence）。")
	return b.String()
}

func callVerdict(c Call) string {
	switch {
	case c.Error != "":
		return "调用失败"
	case c.Outcome.Gated:
		return "被门控拒绝"
	case c.Outcome.IsError:
		return "执行失败"
	}
	return "成功"
}
