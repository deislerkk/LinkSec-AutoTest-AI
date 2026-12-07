package mcpclient

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// CallResult 是一次外部工具调用的结果。
// 预算、参数上限、结果截断与证据由 tools.Invoker 统一施加（ADR-0004），
// 这里只保留传输层与配置层门控（enabled / allowlist / 超时）。
type CallResult struct {
	Content    string `json:"content"`
	IsError    bool   `json:"is_error"`
	Gated      bool   `json:"gated"`
	GateReason string `json:"gate_reason,omitempty"`
}

// Call 执行一次外部工具调用。门控只覆盖配置层：
//   - server 未配置 / enabled=false / 不在 tools_allowlist → 拒绝；
//   - 调用超时按 server 配置施加。
func (m *Manager) Call(ctx context.Context, serverName, toolName string, args json.RawMessage) (CallResult, error) {
	e, ok := m.servers[serverName]
	if !ok {
		return gated("server 未在 mcp.json 中配置"), fmt.Errorf("server 未配置：%s", serverName)
	}
	if !e.cfg.Enabled {
		return gated("server 未启用（enabled=false）"), fmt.Errorf("server 已禁用：%s", serverName)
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
			return gated("工具未在 tools_allowlist 中放行"), fmt.Errorf("工具被 allowlist 拒绝：%s", toolName)
		}
	}

	if err := e.connect(ctx); err != nil {
		return gated("连接失败：" + err.Error()), err
	}

	callCtx, cancel := context.WithTimeout(ctx, time.Duration(e.cfg.TimeoutSeconds)*time.Second)
	defer cancel()
	res, err := e.sess.CallTool(callCtx, &mcp.CallToolParams{Name: toolName, Arguments: jsonRaw(args)})
	if err != nil {
		// stdio 子进程崩溃：复位会话，下次调用自动重建
		if e.cfg.Transport == "stdio" {
			e.close()
		}
		return CallResult{}, err
	}
	return CallResult{Content: joinContent(res.Content), IsError: res.IsError}, nil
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

func gated(reason string) CallResult {
	return CallResult{
		Content:    "[门控拒绝] " + reason,
		Gated:      true,
		GateReason: reason,
	}
}
