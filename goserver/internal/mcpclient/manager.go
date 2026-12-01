package mcpclient

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// ToolInfo 供 agent 使用的工具描述（OpenAI function schema 风格字段）。
type ToolInfo struct {
	Server      string         `json:"server"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

// entry 单个已启用 server 的运行态。
type entry struct {
	cfg    ServerConfig
	mu     sync.Mutex
	client *mcp.Client
	sess   *mcp.ClientSession
	cmd    *exec.Cmd // stdio 子进程
	tools  []ToolInfo
	listed bool
}

// Manager MCP 客户端管理器。
type Manager struct {
	cfg       *Config
	servers   map[string]*entry // 仅含配置中声明的 server（enabled 与 disabled 都在）
	sessions  map[string]int    // conversationID -> 已调用次数
	mu        sync.Mutex
	resultDir string
}

// New 按配置路径创建管理器。配置文件不存在时返回空管理器（行为与无 MCP 一致）。
func New(cfgPath string) (*Manager, error) {
	m := &Manager{
		cfg:      &Config{MaxCallsPerSession: 50, CallTimeoutSeconds: 30, ResultDir: "data/tool_results"},
		servers:  map[string]*entry{},
		sessions: map[string]int{},
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			log.Printf("[mcpclient] 未找到配置文件 %s，MCP 客户端禁用（行为与无配置一致）", cfgPath)
			return m, nil
		}
		return nil, fmt.Errorf("解析 MCP 配置失败: %w", err)
	}
	m.cfg = cfg
	m.resultDir = cfg.ResultDir
	for _, sc := range cfg.Servers {
		sc := sc
		m.servers[sc.Name] = &entry{cfg: sc}
	}
	return m, nil
}

// SetSessionUsage v4.3.0：设定会话已用外部调用次数（测试与运维诊断用）。
func (m *Manager) SetSessionUsage(conversationID string, n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[conversationID] = n
}

// Config 返回当前生效配置（供 /api/tools 展示与诊断）。
func (m *Manager) Config() *Config { return m.cfg }

// ServerExists v4.3.0（M3）：server 是否在配置中声明（含 enabled=false 的 server）。
// 供 HTTP 层把未启用/未放行 server 的调用转发到 Call 的统一门控路径。
func (m *Manager) ServerExists(name string) bool {
	_, ok := m.servers[name]
	return ok
}

// Start 启动所有 enabled 服务器并拉取工具清单（失败仅记日志，不阻断平台启动）。
func (m *Manager) Start(ctx context.Context) {
	for name, e := range m.servers {
		if !e.cfg.Enabled {
			log.Printf("[mcpclient] server %s 未启用（enabled=false），跳过", name)
			continue
		}
		if err := e.connect(ctx); err != nil {
			log.Printf("[mcpclient] server %s 启动失败: %v", name, err)
			continue
		}
		tools, err := e.listTools(ctx)
		if err != nil {
			log.Printf("[mcpclient] server %s 工具清单拉取失败: %v", name, err)
			continue
		}
		e.mu.Lock()
		e.tools = tools
		e.listed = true
		e.mu.Unlock()
		log.Printf("[mcpclient] server %s 就绪：%d 个工具", name, len(tools))
	}
}

// Close 关闭全部会话与 stdio 子进程。
func (m *Manager) Close() {
	for name, e := range m.servers {
		e.close()
		log.Printf("[mcpclient] server %s 已关闭", name)
	}
}

// connect 建立会话（stdio：自 spawn 子进程包装 IOTransport；http：StreamableClientTransport）。
func (e *entry) connect(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.sess != nil {
		return nil
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "linksec", Version: "4.3.0"}, nil)
	var transport mcp.Transport
	switch e.cfg.Transport {
	case "stdio":
		if e.cfg.Command == "" {
			return fmt.Errorf("stdio 传输缺少 command")
		}
		cmd := exec.Command(e.cfg.Command, e.cfg.Args...)
		env := os.Environ()
		for k, v := range e.cfg.Env {
			env = append(env, k+"="+v)
		}
		cmd.Env = env
		stdin, err := cmd.StdinPipe()
		if err != nil {
			return err
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return err
		}
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("启动 stdio 子进程失败: %w", err)
		}
		e.cmd = cmd
		transport = &mcp.IOTransport{Reader: stdout, Writer: stdin}
	case "http":
		if e.cfg.URL == "" {
			return fmt.Errorf("http 传输缺少 url")
		}
		transport = &mcp.StreamableClientTransport{
			Endpoint:   e.cfg.URL,
			HTTPClient: &http.Client{Timeout: time.Duration(e.cfg.TimeoutSeconds+30) * time.Second},
			MaxRetries: 2,
		}
	default:
		return fmt.Errorf("不支持的传输类型：%s（仅支持 stdio / http）", e.cfg.Transport)
	}
	sess, err := client.Connect(ctx, transport, &mcp.ClientSessionOptions{})
	if err != nil {
		if e.cmd != nil {
			e.cmd.Process.Kill()
			e.cmd = nil
		}
		return fmt.Errorf("MCP 握手失败: %w", err)
	}
	e.client = client
	e.sess = sess
	return nil
}

// close 关闭会话与子进程（幂等）。
func (e *entry) close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.sess != nil {
		e.sess.Close()
		e.sess = nil
		e.client = nil
	}
	if e.cmd != nil && e.cmd.Process != nil {
		e.cmd.Process.Kill()
		e.cmd = nil
	}
	e.listed = false
	e.tools = nil
}

// listTools 拉取工具清单并应用 allowlist 过滤。
func (e *entry) listTools(ctx context.Context) ([]ToolInfo, error) {
	if e.sess == nil {
		return nil, fmt.Errorf("会话未建立")
	}
	res, err := e.sess.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		return nil, err
	}
	allow := map[string]bool{}
	for _, t := range e.cfg.ToolsAllowlist {
		allow[t] = true
	}
	hasAllow := len(e.cfg.ToolsAllowlist) > 0
	var out []ToolInfo
	for _, t := range res.Tools {
		if hasAllow && !allow[t.Name] {
			continue
		}
		params, _ := t.InputSchema.(map[string]any)
		if params == nil {
			params = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		out = append(out, ToolInfo{
			Server: e.cfg.Name, Name: t.Name, Description: t.Description, Parameters: params,
		})
	}
	return out, nil
}

// Tools 合并所有已启用且已列出工具清单的 server 工具。
func (m *Manager) Tools() []ToolInfo {
	var out []ToolInfo
	for _, e := range m.servers {
		e.mu.Lock()
		if e.listed {
			out = append(out, e.tools...)
		}
		e.mu.Unlock()
	}
	return out
}

// refresh 重建指定 server 的工具缓存（工具清单变化后调用）。
func (m *Manager) refresh(ctx context.Context, name string) error {
	e, ok := m.servers[name]
	if !ok {
		return fmt.Errorf("server 不存在")
	}
	if !e.cfg.Enabled {
		return fmt.Errorf("server 未启用")
	}
	if err := e.connect(ctx); err != nil {
		return err
	}
	tools, err := e.listTools(ctx)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.tools = tools
	e.listed = true
	e.mu.Unlock()
	return nil
}
