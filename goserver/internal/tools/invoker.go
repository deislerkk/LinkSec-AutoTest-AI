package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// 默认资源边界。测试可以改小，生产用这些值。
const (
	DefaultBudget         = 50
	DefaultMaxArgsBytes   = 32 * 1024
	DefaultMaxResultBytes = 50 * 1024
	DefaultTimeout        = 30 * time.Second

	// maxConversations 限制预算表的规模：智能体每次运行都会产生新会话 ID，
	// 长期运行时按插入顺序淘汰最旧的会话（预算只是资源门控，不是计费）。
	maxConversations = 4096
)

// Policy 是调用器的资源策略：内部与外部工具共用预算、参数与结果边界
// （超时的归属见 Timeout 字段）。
type Policy struct {
	// Budget 是每个会话（ConversationID 非空）的工具调用次数上限；
	// 内部工具与外部 MCP 工具合计，gated 调用不计数。
	Budget int
	// MaxArgsBytes 是单次调用参数 JSON 上限。
	MaxArgsBytes int
	// MaxResultBytes 是单次调用结果上限，超出截断并落盘。
	MaxResultBytes int
	// Timeout 是内部工具的默认单次超时；工具可覆盖。
	// 外部 MCP 调用的超时由适配器按 server 配置施加（调用器不重复设界）。
	Timeout time.Duration
	// OverflowDir 是超限结果落盘目录；空 = 不落盘（只截断）。
	OverflowDir string
}

// Request 是一次工具调用请求。
type Request struct {
	Name string
	Args json.RawMessage
	// Actor 是发起方（用户或智能体 ID），写入证据。
	Actor string
	// ConversationID 是预算与证据的分组键；空 = 不计预算的运维调用。
	ConversationID string
	// Allowed 是智能体白名单；nil = 不限制（HTTP 调用方已过鉴权），
	// 非 nil = 只允许列出的工具名。目录里有工具不等于该智能体能调。
	Allowed []string
}

// Meta 是工具调用元数据（与历史 mcpclient.Meta 字段兼容：
// server/tool 只对外部工具非空，tool 是远端工具名）。
type Meta struct {
	Name          string `json:"name"`
	Source        string `json:"source"`
	Server        string `json:"server,omitempty"`
	Tool          string `json:"tool,omitempty"`
	ArgsSummary   string `json:"args_summary"`
	ResultSummary string `json:"result_summary"`
	ElapsedMs     int64  `json:"elapsed_ms"`
	Gated         bool   `json:"gated"`
	GateReason    string `json:"gate_reason,omitempty"`
}

// Result 是一次工具调用的结果。
type Result struct {
	Content      string `json:"content"`
	IsError      bool   `json:"is_error"`
	Truncated    bool   `json:"truncated,omitempty"`
	OverflowPath string `json:"overflow_path,omitempty"`
	Meta         Meta   `json:"meta"`
}

// Evidence 是一次工具调用的独立证据记录（不再寄生在攻击链里）。
type Evidence struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Source         string `json:"source"`
	Server         string `json:"server,omitempty"`
	Tool           string `json:"tool,omitempty"`
	Actor          string `json:"actor,omitempty"`
	ConversationID string `json:"conversation_id,omitempty"`
	ArgsSummary    string `json:"args_summary"`
	ResultSummary  string `json:"result_summary"`
	ElapsedMs      int64  `json:"elapsed_ms"`
	Gated          bool   `json:"gated"`
	GateReason     string `json:"gate_reason,omitempty"`
	CreatedAt      string `json:"created_at"`
}

// Recorder 是证据落库接缝：状态模块决定何时写盘（ADR-0002）。
type Recorder interface {
	ToolCalled(Evidence)
}

// Invoker 是唯一工具执行入口。
type Invoker struct {
	catalog  *Catalog
	policy   Policy
	recorder Recorder
	now      func() time.Time

	mu    sync.Mutex
	usage map[string]int
	order []string
	seq   atomic.Uint64
}

// NewInvoker 用给定策略装配调用器；零值策略取默认边界。
func NewInvoker(c *Catalog, p Policy, r Recorder) *Invoker {
	if p.Budget <= 0 {
		p.Budget = DefaultBudget
	}
	if p.MaxArgsBytes <= 0 {
		p.MaxArgsBytes = DefaultMaxArgsBytes
	}
	if p.MaxResultBytes <= 0 {
		p.MaxResultBytes = DefaultMaxResultBytes
	}
	if p.Timeout == 0 {
		p.Timeout = DefaultTimeout
	}
	return &Invoker{catalog: c, policy: p, recorder: r, now: time.Now, usage: map[string]int{}}
}

// Policy 返回生效的资源策略（供诊断/展示）。
func (i *Invoker) Policy() Policy { return i.policy }

// Call 执行一次工具调用。门控、预算、截断与证据都在这里施加；
// 内部工具的超时也在这里（外部 MCP 超时由适配器按 server 配置施加）。
//
// 返回的 error 分类：
//   - ErrUnknownTool / ErrBadArgs：调用方错误（HTTP 400）；
//   - 其它 error + Meta.Gated：被门控拒绝（调用未执行）；
//   - 其它 error：执行失败（HTTP 502 / agent 记录失败）。
func (i *Invoker) Call(ctx context.Context, req Request) (Result, error) {
	start := i.now()
	res := Result{Meta: Meta{Name: req.Name, ArgsSummary: summarize(string(req.Args), 200)}}

	tgt, ok := i.catalog.resolve(req.Name)
	if !ok {
		return i.reject(req, res, start, fmt.Errorf("%w：%s", ErrUnknownTool, req.Name), "未知工具："+req.Name)
	}
	res.Meta.Source = tgt.schema.Source
	res.Meta.Server = tgt.server
	res.Meta.Tool = tgt.remote

	if req.Allowed != nil && !contains(req.Allowed, req.Name) {
		reason := "工具未在智能体白名单中放行：" + req.Name
		return i.reject(req, res, start, fmt.Errorf("%s", reason), reason)
	}
	if len(req.Args) > i.policy.MaxArgsBytes {
		reason := fmt.Sprintf("参数 JSON 超限（%d > %d 字节）", len(req.Args), i.policy.MaxArgsBytes)
		return i.reject(req, res, start, fmt.Errorf("%s", reason), reason)
	}
	args, err := decodeArgs(req.Args)
	if err != nil {
		reason := "参数不是合法的 JSON 对象：" + err.Error()
		return i.reject(req, res, start, fmt.Errorf("%w：%s", ErrBadArgs, reason), reason)
	}
	if !i.reserve(req.ConversationID) {
		reason := fmt.Sprintf("会话工具调用次数已达上限（%d）", i.policy.Budget)
		return i.reject(req, res, start, fmt.Errorf("%s", reason), reason)
	}

	callCtx := ctx
	if tgt.tool != nil {
		timeout := i.policy.Timeout
		if tgt.tool.Timeout != 0 {
			timeout = tgt.tool.Timeout
		}
		if timeout > 0 {
			var cancel context.CancelFunc
			callCtx, cancel = context.WithTimeout(ctx, timeout)
			defer cancel()
		}
	}

	if tgt.tool != nil {
		content, err := tgt.tool.Run(callCtx, args)
		if err != nil {
			// 执行失败也消耗了一次调用配额：工具进程可能已经启动。
			res.IsError = true
			res.Content = "工具执行失败：" + err.Error()
			return i.finish(req, res, start), err
		}
		res.Content = content
		return i.finish(req, res, start), nil
	}

	out, err := i.catalog.callExternal(callCtx, tgt.server, tgt.remote, req.Args)
	if out.GateReason != "" {
		// 适配器门控（enabled=false / allowlist / 连接失败）：释放配额，
		// 让门控拒绝不占用会话预算。
		i.release(req.ConversationID)
		return i.reject(req, res, start, fmt.Errorf("%s", out.GateReason), out.GateReason)
	}
	if err != nil {
		res.IsError = true
		res.Content = out.Content
		if res.Content == "" {
			res.Content = "工具调用失败：" + err.Error()
		}
		return i.finish(req, res, start), err
	}
	res.Content, res.IsError = out.Content, out.IsError
	return i.finish(req, res, start), nil
}

// finish 补齐元数据、施加结果截断并记录证据。
func (i *Invoker) finish(req Request, res Result, start time.Time) Result {
	full := res.Content
	res.Meta.ResultSummary = summarize(full, 200)
	if len(full) > i.policy.MaxResultBytes {
		res.Truncated = true
		res.OverflowPath = i.spill(req.Name, full)
		res.Content = cutRune(full, i.policy.MaxResultBytes)
	}
	res.Meta.ElapsedMs = i.now().Sub(start).Milliseconds()
	i.record(req, res)
	return res
}

// reject 记录一次门控拒绝：调用未执行，但证据必须留下。
func (i *Invoker) reject(req Request, res Result, start time.Time, err error, reason string) (Result, error) {
	res.Meta.Gated = true
	res.Meta.GateReason = reason
	res.Meta.ResultSummary = "门控拒绝：" + reason
	res.Content = "[门控拒绝] " + reason
	res.Meta.ElapsedMs = i.now().Sub(start).Milliseconds()
	i.record(req, res)
	if err == nil {
		err = fmt.Errorf("%s", reason)
	}
	return res, err
}

func (i *Invoker) reserve(conv string) bool {
	if conv == "" {
		return true
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if _, seen := i.usage[conv]; !seen {
		if len(i.order) >= maxConversations {
			oldest := i.order[0]
			i.order = i.order[1:]
			delete(i.usage, oldest)
		}
		i.order = append(i.order, conv)
	}
	if i.usage[conv] >= i.policy.Budget {
		return false
	}
	i.usage[conv]++
	return true
}

func (i *Invoker) release(conv string) {
	if conv == "" {
		return
	}
	i.mu.Lock()
	if i.usage[conv] > 0 {
		i.usage[conv]--
	}
	i.mu.Unlock()
}

func (i *Invoker) record(req Request, res Result) {
	if i.recorder == nil {
		return
	}
	now := i.now()
	i.recorder.ToolCalled(Evidence{
		ID:             fmt.Sprintf("%016x-%06x", now.UnixNano(), i.seq.Add(1)),
		Name:           res.Meta.Name,
		Source:         res.Meta.Source,
		Server:         res.Meta.Server,
		Tool:           res.Meta.Tool,
		Actor:          req.Actor,
		ConversationID: req.ConversationID,
		ArgsSummary:    res.Meta.ArgsSummary,
		ResultSummary:  res.Meta.ResultSummary,
		ElapsedMs:      res.Meta.ElapsedMs,
		Gated:          res.Meta.Gated,
		GateReason:     res.Meta.GateReason,
		CreatedAt:      now.Format(time.RFC3339),
	})
}

// spill 把超限结果落盘，返回文件路径；失败时只截断（路径为空）。
func (i *Invoker) spill(name, content string) string {
	dir := i.policy.OverflowDir
	if dir == "" {
		return ""
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return ""
	}
	path := filepath.Join(dir, fmt.Sprintf("%s_%d.txt", sanitize(name), time.Now().UnixNano()))
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		return ""
	}
	return path
}

func decodeArgs(raw json.RawMessage) (map[string]any, error) {
	if len(raw) == 0 {
		return map[string]any{}, nil
	}
	var args map[string]any
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, err
	}
	if args == nil {
		args = map[string]any{}
	}
	return args, nil
}

func summarize(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return cutRune(s, n) + "…"
}

// cutRune 按字节上限截断，但不切在 UTF-8 字符中间。
func cutRune(s string, n int) string {
	if n >= len(s) {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func contains(list []string, x string) bool {
	for _, s := range list {
		if s == x {
			return true
		}
	}
	return false
}

func sanitize(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}
