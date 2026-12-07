package scanner

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// ErrToolMissing 表示工具不可执行（未安装或不在 PATH 中）。
var ErrToolMissing = errors.New("scanner: 工具未安装或不可执行")

// Command 是一条交给工具执行的命令：逻辑工具名 + 参数 + 单条超时。
type Command struct {
	Tool    string
	Args    []string
	Timeout time.Duration
}

// String 返回可读命令行（扫描日志里的 "$ nmap …"）。
func (c Command) String() string {
	return strings.TrimSpace(c.Tool + " " + strings.Join(c.Args, " "))
}

// Output 是工具执行结果。
// 非零退出码不是 Err：解析器仍可读 stdout（nmap 对无开放端口的目标也返回非零）。
type Output struct {
	ExitCode int
	Stdout   string
	Stderr   string
	Err      error
}

// Failed 表示退出码非零。
func (o Output) Failed() bool { return o.ExitCode != 0 }

// Executor 是工具执行接缝。
//
// 编排与解析不直接调用 os/exec：生产实现是 OSExecutor，测试注入假实现，
// 用 XML/文本 fixture 驱动整个扫描流程。测试因此不会跑 nmap/hydra，
// 机器不会被测试拖死（与 gov.Runner 同一思路，但这里按工具分发）。
type Executor interface {
	Run(ctx context.Context, cmd Command) Output
}

// OSExecutor 是生产实现：os/exec，受 ctx 与 Timeout 约束，WaitDelay 兜底。
type OSExecutor struct{}

// Run 执行命令。
// 退出码约定：0 正常，-1 超时，-2 工具缺失，-3 其它执行错误，
// -4 调用方取消（扫描被中止）。
func (OSExecutor) Run(ctx context.Context, cmd Command) Output {
	if cmd.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cmd.Timeout)
		defer cancel()
	}
	c := exec.CommandContext(ctx, cmd.Tool, cmd.Args...)
	// 工具退出后若仍持有管道，WaitDelay 兜底回收，避免扫描 goroutine 挂死。
	c.WaitDelay = 2 * time.Second
	var out, errb strings.Builder
	c.Stdout = &out
	c.Stderr = &errb

	res := Output{}
	err := c.Run()
	res.Stdout, res.Stderr = out.String(), errb.String()
	if err == nil {
		return res
	}
	var ee *exec.ExitError
	switch {
	case ctx.Err() == context.Canceled:
		res.ExitCode, res.Err = -4, ctx.Err()
		res.Stderr = "命令已取消：" + cmd.String()
	case ctx.Err() == context.DeadlineExceeded:
		res.ExitCode = -1
		res.Stderr = fmt.Sprintf("命令超时（>%v）：%s", cmd.Timeout, cmd.String())
	case errors.Is(err, exec.ErrNotFound):
		res.ExitCode, res.Err = -2, ErrToolMissing
		res.Stderr = fmt.Sprintf("工具未找到：%s", cmd.Tool)
	case errors.As(err, &ee):
		res.ExitCode = ee.ExitCode()
	default:
		res.ExitCode, res.Err = -3, err
		res.Stderr = err.Error()
	}
	return res
}

// ToolStatus 是工具探针结果。
type ToolStatus struct {
	Name      string `json:"name"`
	Available bool   `json:"available"`
	Path      string `json:"path"`
	Version   string `json:"version"`
}

// Toolbox 是工具探针接缝：扫描阶段与工具巡检共用同一事实来源。
// Path 不执行任何进程；只有 Probe 会跑一次带超时的版本命令并缓存。
type Toolbox interface {
	// Path 返回可执行路径，未安装返回空串。
	Path(tool string) string
	// Snapshot 返回 tool → path 的值拷贝。
	Snapshot() map[string]string
	// Probe 返回路径与版本（版本探测有超时、有缓存）。
	Probe(tool string) ToolStatus
	// Refresh 重新探测 PATH；路径变化的工具会重新探测版本。
	Refresh()
}

// toolProbeTimeout 是版本探测的单条上限，避免巡检请求被挂住的工具拖死。
const toolProbeTimeout = 2 * time.Second

// versionFlags 版本探测的候选参数（与原实现一致）。
var versionFlags = []string{"-version", "--version", "-h"}

// SystemToolbox 是生产实现：LookPath + 有超时的版本探测。
type SystemToolbox struct {
	exec  Executor
	names []string

	mu    sync.Mutex
	paths map[string]string
	probe map[string]ToolStatus
}

// NewSystemToolbox 创建工具探针并做一次 PATH 探测。
func NewSystemToolbox(exec Executor, names []string) *SystemToolbox {
	t := &SystemToolbox{exec: exec, names: append([]string(nil), names...)}
	t.Refresh()
	return t
}

// Refresh 重新 LookPath。路径没变的工具保留版本缓存，
// 新装上的工具因此不需要重启进程。
func (t *SystemToolbox) Refresh() {
	paths := make(map[string]string, len(t.names))
	for _, name := range t.names {
		if p, err := exec.LookPath(name); err == nil {
			paths[name] = p
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for name, st := range t.probe {
		if paths[name] != st.Path {
			delete(t.probe, name)
		}
	}
	t.paths = paths
}

// Path 返回可执行路径（不执行进程）。
func (t *SystemToolbox) Path(tool string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.paths[tool]
}

// Snapshot 返回当前可用工具的值拷贝。
func (t *SystemToolbox) Snapshot() map[string]string {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]string, len(t.paths))
	for k, v := range t.paths {
		out[k] = v
	}
	return out
}

// Probe 返回路径与版本；版本只探测一次，直到路径变化或 Refresh 清掉缓存。
func (t *SystemToolbox) Probe(tool string) ToolStatus {
	t.mu.Lock()
	if st, ok := t.probe[tool]; ok {
		t.mu.Unlock()
		return st
	}
	path := t.paths[tool]
	t.mu.Unlock()

	st := ToolStatus{Name: tool, Path: path, Available: path != ""}
	if path != "" {
		for _, flag := range versionFlags {
			out := t.exec.Run(context.Background(), Command{
				Tool: tool, Args: []string{flag}, Timeout: toolProbeTimeout,
			})
			if out.Err != nil {
				continue
			}
			line := firstLine(out.Stdout)
			if line == "" {
				line = firstLine(out.Stderr)
			}
			if line != "" {
				st.Version = trunc(line, 40)
				break
			}
		}
	}

	t.mu.Lock()
	if t.probe == nil {
		t.probe = map[string]ToolStatus{}
	}
	t.probe[tool] = st
	t.mu.Unlock()
	return st
}

func firstLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			return line
		}
	}
	return ""
}
