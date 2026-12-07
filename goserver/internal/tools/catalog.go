// Package tools 是 agent 工具目录与工具调用模块。
//
// 目录（Catalog）是工具 schema 的唯一事实来源：内部工具由拥有领域实现的模块
// 注册，外部 MCP 工具经 Provider 接缝进入同一个目录。调用器（Invoker）是唯一
// 执行入口：白名单、预算、超时、参数上限、结果截断与证据都只在这里施加；
// 适配器只负责执行，不再各带一套门控。
//
// 运行时接口只有两个：
//
//	Catalog.Schemas()            工具目录快照（内部 + 外部）
//	Invoker.Call(ctx, Request)   唯一执行入口
//
// 装配期用 Register/SetProvider，HTTP 层用 Internal/External/Allowed
// 读取目录切片；这些都不执行工具。
package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// SourceInternal 内部工具（直接调用领域实现）。
	SourceInternal = "internal"
	// SourceMCP 外部 MCP 工具（经 Provider 接缝）。
	SourceMCP = "mcp"
)

var (
	// ErrUnknownTool 目录中没有这个工具（LLM 幻觉或调用方拼错）。
	ErrUnknownTool = errors.New("tools: unknown tool")
	// ErrBadArgs 参数不是合法的 JSON 对象。
	ErrBadArgs = errors.New("tools: bad args")
)

// Schema 是目录对外展示的工具契约（OpenAI function schema 风格）。
type Schema struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
	Source      string         `json:"source"`
	Server      string         `json:"server,omitempty"`
	Tool        string         `json:"tool,omitempty"`
}

// Tool 是一个内部工具：契约、实现与资源边界。
//
// Binaries 是智能体工具白名单里的二进制名：白名单与该列表有交集即放行，
// 空表示「不需要外部二进制」（如读事实黑板）。这使智能体的 tools 白名单
// 仍然是权限边界，而不是被目录绕过。
type Tool struct {
	Name        string
	Description string
	Parameters  map[string]any
	Binaries    []string
	// Timeout 覆盖调用器的默认单次超时；0 = 用默认，负值 = 不额外限时。
	Timeout time.Duration
	// Run 是领域实现。ctx 由调用器施加超时，返回内容或错误。
	Run func(ctx context.Context, args map[string]any) (string, error)
}

// ExternalTool 是外部 MCP 服务暴露的工具（由 Provider 提供）。
type ExternalTool struct {
	Server      string
	Tool        string
	Description string
	Parameters  map[string]any
}

// ExternalResult 是外部适配器的执行结果。
// GateReason 非空表示适配器在连接/配置层拒绝执行（enabled / allowlist / 连接失败）。
type ExternalResult struct {
	Content    string
	IsError    bool
	GateReason string
}

// Provider 是外部工具接缝：生产实现是 MCP 客户端，测试用假实现。
// 两个适配器（MCP / 假实现）说明这是真实接缝，而不是假设的抽象。
type Provider interface {
	ExternalTools() []ExternalTool
	ServerExists(server string) bool
	CallExternal(ctx context.Context, server, tool string, args json.RawMessage) (ExternalResult, error)
}

// Catalog 是工具目录：内部注册表 + 外部提供者。
// 并发安全：注册发生在启动装配期，读取可在任意请求中并发进行。
type Catalog struct {
	mu       sync.RWMutex
	internal []Tool
	provider Provider
}

// NewCatalog 创建空目录。provider 可为 nil（无外部工具）。
func NewCatalog(provider Provider) *Catalog {
	return &Catalog{provider: provider}
}

// SetProvider 装配外部工具提供者（MCP 客户端在启动后装配）。
func (c *Catalog) SetProvider(p Provider) {
	c.mu.Lock()
	c.provider = p
	c.mu.Unlock()
}

// Register 注册内部工具。空名、空实现与重名是装配错误，启动时 panic。
func (c *Catalog) Register(t Tool) {
	if t.Name == "" {
		panic("tools: 工具名不能为空")
	}
	if t.Run == nil {
		panic("tools: 工具 " + t.Name + " 缺少实现")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, old := range c.internal {
		if old.Name == t.Name {
			panic("tools: 工具重复注册：" + t.Name)
		}
	}
	c.internal = append(c.internal, t)
}

// ExternalName 是外部工具在目录里的唯一函数名。
func ExternalName(server, tool string) string {
	return "mcp__" + server + "__" + tool
}

// Internal 返回内部工具契约（按注册顺序，输出稳定）。
func (c *Catalog) Internal() []Schema {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]Schema, 0, len(c.internal))
	for _, t := range c.internal {
		out = append(out, t.schema())
	}
	return out
}

// External 返回外部工具契约（按函数名排序，输出稳定）。
func (c *Catalog) External() []Schema {
	c.mu.RLock()
	p := c.provider
	c.mu.RUnlock()
	if p == nil {
		return []Schema{}
	}
	tools := p.ExternalTools()
	out := make([]Schema, 0, len(tools))
	for _, t := range tools {
		out = append(out, Schema{
			Name:        ExternalName(t.Server, t.Tool),
			Description: fmt.Sprintf("[外部 MCP 工具 · %s] %s", t.Server, t.Description),
			Parameters:  parametersOrEmpty(t.Parameters),
			Source:      SourceMCP,
			Server:      t.Server,
			Tool:        t.Tool,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Schemas 返回完整目录：内部在前（注册顺序），外部在后（按名称排序）。
func (c *Catalog) Schemas() []Schema {
	return append(c.Internal(), c.External()...)
}

// Allowed 把智能体的二进制工具白名单翻译成目录工具名。
//
//   - 内部工具：Binaries 为空（通用工具）或与白名单有交集；
//   - 外部工具：白名单显式写了完整函数名（mcp__server__tool）。
//
// 返回值用于 Invoker.Request.Allowed，因此「目录里有」不等于「该智能体能调」。
func (c *Catalog) Allowed(binaries []string) []string {
	want := make(map[string]bool, len(binaries))
	for _, b := range binaries {
		want[b] = true
	}
	c.mu.RLock()
	internal := append([]Tool(nil), c.internal...)
	p := c.provider
	c.mu.RUnlock()

	out := []string{}
	for _, t := range internal {
		if len(t.Binaries) == 0 {
			out = append(out, t.Name)
			continue
		}
		for _, b := range t.Binaries {
			if want[b] {
				out = append(out, t.Name)
				break
			}
		}
	}
	if p != nil {
		for _, t := range p.ExternalTools() {
			name := ExternalName(t.Server, t.Tool)
			if want[name] {
				out = append(out, name)
			}
		}
	}
	sort.Strings(out)
	return out
}

// callExternal 经外部适配器执行一次调用。provider 在锁内取出，
// 避免运行期替换 provider 时的数据竞争。
func (c *Catalog) callExternal(ctx context.Context, server, tool string, args json.RawMessage) (ExternalResult, error) {
	c.mu.RLock()
	p := c.provider
	c.mu.RUnlock()
	if p == nil {
		return ExternalResult{}, fmt.Errorf("tools: 外部工具不可用")
	}
	return p.CallExternal(ctx, server, tool, args)
}

// target 是解析后的可执行入口：内部工具或外部 server/tool。
type target struct {
	schema Schema
	tool   *Tool
	server string
	remote string
}

// resolve 在目录中查找工具。
//
// 外部工具的解析以已列出的注册表为准；注册表未命中但 server 在配置中声明
// （enabled=false 或工具未放行）时仍解析成功，交给适配器输出确定性的门控原因
// （防御 LLM 幻觉调用未放行工具）。
func (c *Catalog) resolve(name string) (target, bool) {
	c.mu.RLock()
	internal := append([]Tool(nil), c.internal...)
	p := c.provider
	c.mu.RUnlock()

	for i := range internal {
		if internal[i].Name == name {
			return target{schema: internal[i].schema(), tool: &internal[i]}, true
		}
	}
	if p == nil {
		return target{}, false
	}
	for _, t := range p.ExternalTools() {
		if ExternalName(t.Server, t.Tool) == name {
			return target{schema: Schema{
				Name: name, Description: t.Description, Parameters: parametersOrEmpty(t.Parameters),
				Source: SourceMCP, Server: t.Server, Tool: t.Tool,
			}, server: t.Server, remote: t.Tool}, true
		}
	}
	rest, ok := strings.CutPrefix(name, "mcp__")
	if !ok {
		return target{}, false
	}
	i := strings.Index(rest, "__")
	if i <= 0 || !p.ServerExists(rest[:i]) {
		return target{}, false
	}
	server, remote := rest[:i], rest[i+2:]
	return target{
		schema: Schema{Name: name, Source: SourceMCP, Server: server, Tool: remote},
		server: server, remote: remote,
	}, true
}

func (t Tool) schema() Schema {
	return Schema{
		Name: t.Name, Description: t.Description,
		Parameters: parametersOrEmpty(t.Parameters), Source: SourceInternal,
	}
}

func parametersOrEmpty(p map[string]any) map[string]any {
	if p == nil {
		return map[string]any{"type": "object", "properties": map[string]any{}}
	}
	return p
}
