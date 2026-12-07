// Package toolinvoker 工具目录 + 统一调用器（M1-2，ADR-003）。
// 内部工具与外部 MCP 工具的「唯一 schema 来源」与「统一执行入口」：
// 门控/预算/超时/截断/证据记录集中在此，handler 与 agent 循环共用。
package toolinvoker

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// InvokeFunc 工具执行函数（args 为 JSON 参数）。
type InvokeFunc func(ctx context.Context, args json.RawMessage) (string, error)

// Tool 工具定义（OpenAI function schema 风格）。
type Tool struct {
	Name        string
	Description string
	Parameters  map[string]any // input schema（properties/required）
	Fn          InvokeFunc
}

// Result 调用结果（含证据元数据）。
type Result struct {
	Content  string `json:"content"`
	IsError  bool   `json:"is_error"`
	Elapsed  int64  `json:"elapsed_ms"`
	Internal bool   `json:"internal"`
}

// EvidenceFn 证据回调（每次调用后触发；由平台层落攻击链证据/审计）。
type EvidenceFn func(name string, args json.RawMessage, res Result)

// Invoker 工具调用器。
type Invoker struct {
	mu       sync.RWMutex
	tools    map[string]Tool
	maxArgs  int
	evidence EvidenceFn
}

// New 创建调用器（maxArgs：参数 JSON 上限，沿用 MCP 门控口径 32KB）。
func New(maxArgs int) *Invoker {
	if maxArgs <= 0 {
		maxArgs = 32 * 1024
	}
	return &Invoker{tools: map[string]Tool{}, maxArgs: maxArgs}
}

// WithEvidence 注册证据回调。
func (iv *Invoker) WithEvidence(fn EvidenceFn) *Invoker {
	iv.evidence = fn
	return iv
}

// Register 注册内部工具（唯一 schema 来源）。
func (iv *Invoker) Register(t Tool) {
	iv.mu.Lock()
	defer iv.mu.Unlock()
	iv.tools[t.Name] = t
}

// Has 是否已注册。
func (iv *Invoker) Has(name string) bool {
	iv.mu.RLock()
	defer iv.mu.RUnlock()
	_, ok := iv.tools[name]
	return ok
}

// Catalog 全部内部工具 schema（唯一来源；GET /api/tools 的 internal 列表）。
func (iv *Invoker) Catalog() []map[string]any {
	iv.mu.RLock()
	defer iv.mu.RUnlock()
	out := []map[string]any{}
	for _, t := range iv.tools {
		params := t.Parameters
		if params == nil {
			params = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		out = append(out, map[string]any{
			"name": t.Name, "description": t.Description, "parameters": params,
		})
	}
	return out
}

// Call 统一执行内部工具：存在性 → 参数上限 → 执行 → 证据回调。
// 未知工具返回 error（外部 mcp__* 工具由调用方在 MCP 适配器路径处理）。
func (iv *Invoker) Call(ctx context.Context, name string, args json.RawMessage) (Result, error) {
	iv.mu.RLock()
	t, ok := iv.tools[name]
	iv.mu.RUnlock()
	if !ok {
		return Result{IsError: true, Internal: true}, fmt.Errorf("未知的内部工具：%s", name)
	}
	if len(args) > iv.maxArgs {
		res := Result{Content: fmt.Sprintf("[门控拒绝] 参数 JSON 超限（%d > %d 字节）", len(args), iv.maxArgs), IsError: true, Internal: true}
		if iv.evidence != nil {
			iv.evidence(name, args, res)
		}
		return res, nil
	}
	start := time.Now()
	content, err := t.Fn(ctx, args)
	res := Result{Content: content, Internal: true, Elapsed: time.Since(start).Milliseconds()}
	if err != nil {
		res.IsError = true
		if res.Content == "" {
			res.Content = "工具执行异常：" + err.Error()
		}
	}
	if iv.evidence != nil {
		iv.evidence(name, args, res)
	}
	return res, nil
}
