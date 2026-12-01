package mcpclient

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// 限制常量（确定性安全门控）。
const (
	MaxArgsBytes     = 32 * 1024 // 单次调用参数 JSON 上限 32KB
	MaxResultBytes   = 50 * 1024 // 结果大小上限 50KB
	DefaultBudget    = 50        // 每会话外部工具调用次数上限（默认）
)

// CallResult 工具调用结果。
type CallResult struct {
	Content      string `json:"content"`
	IsError      bool   `json:"is_error"`
	Truncated    bool   `json:"truncated,omitempty"`
	OverflowPath string `json:"overflow_path,omitempty"`
}

// Meta 证据元数据（随 agent tool_calls 记录）。
type Meta struct {
	Server        string `json:"server"`
	Tool          string `json:"tool"`
	ArgsSummary   string `json:"args_summary"`
	ResultSummary string `json:"result_summary"`
	ElapsedMs     int64  `json:"elapsed_ms"`
	Gated         bool   `json:"gated"`
	GateReason    string `json:"gate_reason,omitempty"`
}

// Call 执行一次外部工具调用（全部门控在此）。
// conversationID 用于会话预算计数（空字符串 = 不计预算的运维调用，仍受其余门控约束）。
func (m *Manager) Call(ctx context.Context, serverName, toolName string, args json.RawMessage, conversationID string) (CallResult, Meta, error) {
	start := time.Now()
	meta := Meta{Server: serverName, Tool: toolName, ArgsSummary: summarize(string(args), 200)}

	e, ok := m.servers[serverName]
	if !ok {
		res, m2 := gated(meta, start, "server 未在 mcp.json 中配置")
		return res, m2, fmt.Errorf("server 未配置：%s", serverName)
	}
	if !e.cfg.Enabled {
		res, m2 := gated(meta, start, "server 未启用（enabled=false）")
		return res, m2, fmt.Errorf("server 已禁用：%s", serverName)
	}
	if len(e.cfg.ToolsAllowlist) > 0 {
		allow := false
		for _, t := range e.cfg.ToolsAllowlist {
			if t == toolName {
				allow = true
				break
			}
		}
		if !allow {
			res, m2 := gated(meta, start, "工具未在 tools_allowlist 中放行")
			return res, m2, fmt.Errorf("工具被 allowlist 拒绝：%s", toolName)
		}
	}
	if len(args) > MaxArgsBytes {
		res, m2 := gated(meta, start, fmt.Sprintf("参数 JSON 超限（%d > %d 字节）", len(args), MaxArgsBytes))
		return res, m2, fmt.Errorf("参数过大")
	}

	// 会话预算
	if conversationID != "" {
		m.mu.Lock()
		used := m.sessions[conversationID]
		budget := m.cfg.MaxCallsPerSession
		m.mu.Unlock()
		if budget <= 0 {
			budget = DefaultBudget
		}
		if used >= budget {
			res, m2 := gated(meta, start, fmt.Sprintf("会话外部工具调用次数已达上限（%d）", budget))
			return res, m2, fmt.Errorf("会话预算耗尽")
		}
	}

	if err := e.connect(ctx); err != nil {
		res, m2 := gated(meta, start, "连接失败："+err.Error())
		return res, m2, err
	}

	callCtx, cancel := context.WithTimeout(ctx, time.Duration(e.cfg.TimeoutSeconds)*time.Second)
	defer cancel()
	res, err := e.sess.CallTool(callCtx, &mcp.CallToolParams{Name: toolName, Arguments: jsonRaw(args)})
	if err != nil {
		// stdio 子进程崩溃：复位会话，下次调用自动重建
		if e.cfg.Transport == "stdio" {
			e.close()
		}
		meta.ElapsedMs = time.Since(start).Milliseconds()
		meta.ResultSummary = "调用失败：" + err.Error()
		return CallResult{}, meta, err
	}

	content := joinContent(res.Content)
	meta.ResultSummary = summarize(content, 200)
	meta.ElapsedMs = time.Since(start).Milliseconds()

	// 结果大小上限：超出截断 + 落盘
	result := CallResult{Content: content, IsError: res.IsError}
	if len(content) > MaxResultBytes {
		result.Truncated = true
		result.OverflowPath = m.spill(serverName, toolName, content)
		result.Content = content[:MaxResultBytes]
	}

	// 会话计数
	if conversationID != "" {
		m.mu.Lock()
		m.sessions[conversationID]++
		m.mu.Unlock()
	}
	return result, meta, nil
}

// jsonRaw 把 json.RawMessage 包装为 any（SDK 会原样 marshal）。
func jsonRaw(b json.RawMessage) any {
	if len(b) == 0 {
		return map[string]any{}
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return string(b)
	}
	return v
}

// joinContent 合并 Content（文本内容拼接）。
func joinContent(contents []mcp.Content) string {
	var b strings.Builder
	for _, c := range contents {
		switch t := c.(type) {
		case *mcp.TextContent:
			b.WriteString(t.Text)
		default:
			// 其它内容类型：JSON 序列化保底
			if data, err := json.Marshal(c); err == nil {
				b.Write(data)
				b.WriteByte('\n')
			}
		}
	}
	return b.String()
}

// spill 超限结果落盘，返回文件路径。
func (m *Manager) spill(server, tool, content string) string {
	dir := m.resultDir
	if dir == "" {
		dir = "data/tool_results"
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Printf("[mcpclient] 结果落盘失败：%v", err)
		return ""
	}
	name := filepath.Join(dir, fmt.Sprintf("%s_%s_%d.json", sanitize(server), sanitize(tool), time.Now().UnixNano()))
	if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
		log.Printf("[mcpclient] 结果落盘失败：%v", err)
		return ""
	}
	return name
}

func sanitize(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func summarize(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func gated(meta Meta, start time.Time, reason string) (CallResult, Meta) {
	meta.Gated = true
	meta.GateReason = reason
	meta.ElapsedMs = time.Since(start).Milliseconds()
	meta.ResultSummary = "门控拒绝：" + reason
	return CallResult{Content: "[门控拒绝] " + reason}, meta
}
