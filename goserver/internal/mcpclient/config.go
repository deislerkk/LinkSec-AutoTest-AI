// Package mcpclient MCP 客户端模块（v4.3.0 M1）。
//
// 按配置连接外部 MCP 服务器（stdio 子进程 / streamable HTTP），
// 拉取工具清单并执行工具调用。本包只承担传输与配置层门控：
//   - 未 enabled 的 server 一律不启动、不可调用
//   - tools_allowlist 未放行的工具一律拒绝
//   - 调用超时（默认 30s，可配）
//
// 跨内部/外部的统一策略在 tools.Invoker：每会话调用预算、
// 参数大小上限、结果截断与证据记录（ADR-0004）。本包通过
// ExternalTools / CallExternal 实现 tools.Provider。
//
// 无 mcp.json 时本模块退化为空实现（平台行为与 v4.2.0 完全一致）。
package mcpclient

import (
	"encoding/json"
	"os"
)

// ServerConfig 单个 MCP 服务器配置（mcp.json 的 servers[] 元素）。
type ServerConfig struct {
	Name           string            `json:"name"`
	Transport      string            `json:"transport"` // stdio | http
	Command        string            `json:"command,omitempty"`
	Args           []string          `json:"args,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	URL            string            `json:"url,omitempty"`
	Enabled        bool              `json:"enabled"`
	ToolsAllowlist []string          `json:"tools_allowlist,omitempty"` // 空 = 全部放行
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"` // 默认 30
}

// Config mcp.json 顶层结构。
type Config struct {
	MaxCallsPerSession int            `json:"max_calls_per_session"` // 每会话预算（默认 50），由 tools.Invoker 施加
	CallTimeoutSeconds int            `json:"call_timeout_seconds"`  // 单次调用超时（默认 30s）
	ResultDir          string         `json:"result_dir"`            // 超限结果落盘目录（默认 data/tool_results）
	Servers            []ServerConfig `json:"servers"`
}

// LoadConfig 读取并规范化配置。
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	cfg.normalize()
	return &cfg, nil
}

// DefaultPath 默认配置路径：LINKSEC_MCP_CONFIG 环境变量或 ./mcp.json。
func DefaultPath() string {
	if p := os.Getenv("LINKSEC_MCP_CONFIG"); p != "" {
		return p
	}
	return "mcp.json"
}

func (c *Config) normalize() {
	if c.MaxCallsPerSession <= 0 {
		c.MaxCallsPerSession = 50
	}
	if c.CallTimeoutSeconds <= 0 {
		c.CallTimeoutSeconds = 30
	}
	if c.ResultDir == "" {
		c.ResultDir = "data/tool_results"
	}
	for i := range c.Servers {
		if c.Servers[i].TimeoutSeconds <= 0 {
			c.Servers[i].TimeoutSeconds = c.CallTimeoutSeconds
		}
	}
}
