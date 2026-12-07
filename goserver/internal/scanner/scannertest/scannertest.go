// Package scannertest 提供扫描引擎的测试替身：假执行器与假工具探针。
//
// 用它们装配的引擎不会启动任何真实进程（nmap/hydra 等），
// 因此测试既不需要安装工具，也不会被真实扫描拖住机器。
// 生产代码不引用本包，只有测试引用（与 httptest 的定位一致）。
package scannertest

import (
	"context"
	"fmt"
	"sync"
	"time"

	"linksec/goserver/internal/scanner"
)

// DefaultMaxCalls 是单个假执行器的调用上限：测试只产生个位数调用，
// 超过说明编排出现失控循环（例如阶段没有跳过缺失工具），应当立刻失败。
const DefaultMaxCalls = 256

// Handler 是某个工具的假实现。阻塞型 handler 应监听 ctx.Done()，
// 这样 Stop/Cancel 测试可以在毫秒级结束。
type Handler func(ctx context.Context, cmd scanner.Command) scanner.Output

// Executor 是假执行器：按工具名分发，记录调用次数并限制上限。
type Executor struct {
	mu       sync.Mutex
	handlers map[string]Handler
	calls    int
	maxCalls int
}

// NewExecutor 创建假执行器。maxCalls<=0 使用 DefaultMaxCalls。
func NewExecutor(maxCalls int) *Executor {
	if maxCalls <= 0 {
		maxCalls = DefaultMaxCalls
	}
	return &Executor{handlers: map[string]Handler{}, maxCalls: maxCalls}
}

// Handle 注册工具实现。
func (e *Executor) Handle(tool string, h Handler) {
	e.mu.Lock()
	e.handlers[tool] = h
	e.mu.Unlock()
}

// Calls 返回已执行的命令数。
func (e *Executor) Calls() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.calls
}

// Run 实现 scanner.Executor。未注册的工具按「未安装」返回，与真实接缝一致。
func (e *Executor) Run(ctx context.Context, cmd scanner.Command) scanner.Output {
	e.mu.Lock()
	e.calls++
	calls := e.calls
	h := e.handlers[cmd.Tool]
	e.mu.Unlock()
	if calls > e.maxCalls {
		panic(fmt.Sprintf("scannertest: 假执行器调用超过上限 %d（失控循环）", e.maxCalls))
	}
	if h == nil {
		return scanner.Output{ExitCode: -2, Stderr: "工具未找到：" + cmd.Tool, Err: scanner.ErrToolMissing}
	}
	if cmd.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cmd.Timeout)
		defer cancel()
	}
	return h(ctx, cmd)
}

// Static 返回固定输出的 handler。
func Static(out scanner.Output) Handler {
	return func(context.Context, scanner.Command) scanner.Output { return out }
}

// XML 返回「成功执行且 stdout 为给定 XML」的 handler。
func XML(body string) Handler {
	return Static(scanner.Output{Stdout: body})
}

// Tools 是假工具探针：map 的键是「已安装」的工具。
type Tools map[string]string

// Path 实现 scanner.Toolbox。
func (t Tools) Path(tool string) string { return t[tool] }

// Snapshot 实现 scanner.Toolbox。
func (t Tools) Snapshot() map[string]string {
	out := make(map[string]string, len(t))
	for k, v := range t {
		out[k] = v
	}
	return out
}

// Probe 实现 scanner.Toolbox：版本是固定值，不执行进程。
func (t Tools) Probe(tool string) scanner.ToolStatus {
	p := t[tool]
	st := scanner.ToolStatus{Name: tool, Available: p != "", Path: p}
	if p != "" {
		st.Version = "test-" + tool
	}
	return st
}

// Refresh 实现 scanner.Toolbox（假探针无需刷新）。
func (t Tools) Refresh() {}

// NewEngine 用假依赖装配引擎；tools 是「已安装」的工具名。
func NewEngine(tools ...string) (*scanner.Engine, *Executor) {
	exec := NewExecutor(DefaultMaxCalls)
	return NewEngineWith(tools, exec), exec
}

// NewEngineWith 用给定假执行器装配引擎（需要预先注册 handler 时用）。
func NewEngineWith(tools []string, exec *Executor) *scanner.Engine {
	probe := Tools{}
	for _, name := range tools {
		probe[name] = "/usr/bin/" + name
	}
	return scanner.NewEngineWith(scanner.Options{
		Executor: exec,
		Tools:    probe,
		Timeout:  5 * time.Second, // 测试里任何真实阻塞都会很快暴露
	})
}
