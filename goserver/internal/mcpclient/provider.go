package mcpclient

import (
	"context"
	"encoding/json"

	"linksec/goserver/internal/tools"
)

// ExternalTools 实现 tools.Provider：把已列出工具并入统一目录。
// 未启用 / 连接失败的 server 不会出现在目录里；它们的调用仍由
// Call 的配置层门控给出确定性拒绝原因（防幻觉调用）。
func (m *Manager) ExternalTools() []tools.ExternalTool {
	infos := m.Tools()
	out := make([]tools.ExternalTool, 0, len(infos))
	for _, t := range infos {
		out = append(out, tools.ExternalTool{
			Server: t.Server, Tool: t.Name,
			Description: t.Description, Parameters: t.Parameters,
		})
	}
	return out
}

// CallExternal 实现 tools.Provider（外部 MCP 适配器）。
func (m *Manager) CallExternal(ctx context.Context, server, tool string, args json.RawMessage) (tools.ExternalResult, error) {
	res, err := m.Call(ctx, server, tool, args)
	return tools.ExternalResult{
		Content: res.Content, IsError: res.IsError, GateReason: res.GateReason,
	}, err
}

var _ tools.Provider = (*Manager)(nil)
