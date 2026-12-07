package gov

import (
	"context"
	"fmt"
	"net/http"
	"sync"
)

// Config 是治理模块的装配参数。除 Actions 外都是小函数注入，
// 让 gov 不依赖 rbac、审批中心、审计等具体实现。
type Config struct {
	Actions []Action                              // 受治理动作目录
	Policy  func() Policy                         // 设置快照（审批模式 / 能力开关）
	Actor   func(*http.Request) (Actor, bool)     // 请求身份（false = 未登录）
	Open    func(ApprovalRequest) (string, error) // 建审批单
	Audit   func(event, detail string)            // 审计留痕
}

// Governor 是进程内唯一的治理模块：动作目录 + 决策 + 执行器注册表。
type Governor struct {
	actions map[string]Action
	cfg     Config

	mu        sync.RWMutex
	executors map[string]Executor
}

// New 装配治理模块。未知动作或重复 ID 直接 panic：启动即失败，
// 避免运行时才发现「路由绑了一个不存在的动作」。
func New(cfg Config) *Governor {
	if cfg.Policy == nil {
		panic("gov: 缺少 Policy")
	}
	if cfg.Actor == nil {
		panic("gov: 缺少 Actor")
	}
	if cfg.Open == nil {
		panic("gov: 缺少 Open")
	}
	g := &Governor{
		actions:   make(map[string]Action, len(cfg.Actions)),
		cfg:       cfg,
		executors: map[string]Executor{},
	}
	for _, a := range cfg.Actions {
		if a.ID == "" {
			panic("gov: 动作缺少 ID")
		}
		if _, dup := g.actions[a.ID]; dup {
			panic("gov: 动作 ID 重复：" + a.ID)
		}
		g.actions[a.ID] = a
	}
	return g
}

// Action 按 ID 取动作。
func (g *Governor) Action(id string) (Action, bool) {
	a, ok := g.actions[id]
	return a, ok
}

// Actions 返回动作目录的副本（供文档/审计核对）。
func (g *Governor) Actions() []Action {
	out := make([]Action, 0, len(g.actions))
	for _, a := range g.actions {
		out = append(out, a)
	}
	return out
}

// Input 是执行一个动作所需的全部输入（与 HTTP 解耦）。
type Input struct {
	Params map[string]string // 路径参数（sid / wid）
	Body   map[string]any    // 请求体（已解码）
	Actor  Actor             // 执行身份（审批时是审批人）
}

// Executor 是动作的领域执行函数。审批通过后由 Execute 直接调用，
// 不再把请求重新丢回 HTTP 栈。
type Executor func(ctx context.Context, in Input) (any, error)

// Register 注册动作执行器。
func (g *Governor) Register(actionID string, fn Executor) {
	if _, ok := g.actions[actionID]; !ok {
		panic("gov: 为未定义的动作注册执行器：" + actionID)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.executors[actionID] = fn
}

// Execute 直接执行一个动作（边界裁决已放行）。策略里的审批模式保持原样：
// 如果动作在当下仍需要审批，Execute 拒绝执行，而不是悄悄放行。这样即使
// 未来有人把受治理 handler 误注册成普通路由，也不会绕开审批。
func (g *Governor) Execute(ctx context.Context, actionID string, in Input) (any, error) {
	return g.execute(ctx, actionID, in, false)
}

// ExecuteApproved 执行一张已批准的审批单。审批环节已经完成，因此策略里的
// ApprovalMode 置为 false；权限、能力开关与危险命令仍用同一个 Decide 复核。
func (g *Governor) ExecuteApproved(ctx context.Context, actionID string, in Input) (any, error) {
	return g.execute(ctx, actionID, in, true)
}

func (g *Governor) execute(ctx context.Context, actionID string, in Input, approved bool) (any, error) {
	action, ok := g.actions[actionID]
	if !ok {
		return nil, fmt.Errorf("未知动作：%s", actionID)
	}
	p := g.cfg.Policy()
	if approved {
		p.ApprovalMode = false
	}
	d := Decide(p, in.Actor, action, in.Body)
	switch d.Outcome {
	case Deny:
		return nil, &ErrDenied{Action: actionID, Reason: d.Reason}
	case Pending:
		return nil, &ErrApprovalRequired{Action: actionID}
	}
	g.mu.RLock()
	fn := g.executors[actionID]
	g.mu.RUnlock()
	if fn == nil {
		return nil, fmt.Errorf("动作未注册执行器：%s", actionID)
	}
	return fn(ctx, in)
}
