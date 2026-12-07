// Package contract 拥有 API 契约夹具：路由清单与样例响应。
//
// Python 基线删除后，契约夹具是唯一的跨版本对照物。它只描述「对外承诺」，
// 不含任何领域实现：handler、存储与治理规则仍然只存在于 Go 侧。测试从正在
// 装配的 Server 读取路由表与样例响应，与夹具比较；`-update-contract` 用同一套
// 逻辑重新生成夹具，因此夹具既不会手写漂移，也不会变成第二份业务代码。
//
// 对外接口只有四件事：加载、保存、路由比对与样例比对。
package contract

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Route 是路由契约的一条记录。Governed 表示该路由经过治理模块裁决，
// Action 是治理动作 ID（未受治理路由为空）。
type Route struct {
	Method   string `json:"method"`
	Path     string `json:"path"`
	Governed bool   `json:"governed,omitempty"`
	Action   string `json:"action,omitempty"`
}

// Request 是样例请求。Body 只在需要写操作时出现。
type Request struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Body   any    `json:"body,omitempty"`
}

// Sample 是一条可重放的 API 样例：请求、期望状态码与期望响应体。
// IgnoreKeys 在比对前递归删除：时间戳、随机 ID 等非契约字段。
type Sample struct {
	Name        string   `json:"name"`
	Request     Request  `json:"request"`
	Status      int      `json:"status"`
	ContentType string   `json:"content_type,omitempty"`
	Body        any      `json:"body,omitempty"`
	IgnoreKeys  []string `json:"ignore_keys,omitempty"`
}

// Fixture 是一个契约文件：路由清单与（可选的）样例响应。
// 旧版 Python 路由清单复用同一结构，只填 Routes。
type Fixture struct {
	Version     int      `json:"version"`
	GeneratedAt string   `json:"generated_at,omitempty"`
	Note        string   `json:"note,omitempty"`
	Routes      []Route  `json:"routes,omitempty"`
	Samples     []Sample `json:"samples,omitempty"`
}

var pathParam = regexp.MustCompile(`\{[^}]+\}`)

// NormalizePath 把 {name} 统一成 {param}：参数名不是 URL 契约的一部分，
// 但「这里有一段路径参数」是。这样 Python 的 <sid> 与 Go 的 {sid} 可比。
func NormalizePath(path string) string {
	return pathParam.ReplaceAllString(path, "{param}")
}

// NormalizeRoute 返回规范化后的单条路由。
func NormalizeRoute(r Route) Route {
	r.Method = strings.ToUpper(strings.TrimSpace(r.Method))
	r.Path = NormalizePath(strings.TrimSpace(r.Path))
	return r
}

// NormalizeRoutes 规范化并排序，保证夹具与实测输出可直接比较。
func NormalizeRoutes(in []Route) []Route {
	out := make([]Route, 0, len(in))
	for _, r := range in {
		out = append(out, NormalizeRoute(r))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		if out[i].Governed != out[j].Governed {
			return !out[i].Governed
		}
		return out[i].Action < out[j].Action
	})
	return out
}

// RouteKey 只比较 method + path（兼容性检查用）。
func RouteKey(r Route) string {
	r = NormalizeRoute(r)
	return r.Method + " " + r.Path
}

// MissingRoutes 返回 legacy 中 exist 缺失的路由。删除旧实现前，这组检查
// 必须为空；否则收敛会悄悄丢掉前端仍在调用的接口。
func MissingRoutes(legacy, actual []Route) []Route {
	have := make(map[string]bool, len(actual))
	for _, r := range actual {
		have[RouteKey(r)] = true
	}
	var missing []Route
	for _, r := range NormalizeRoutes(legacy) {
		if !have[RouteKey(r)] {
			missing = append(missing, r)
		}
	}
	return missing
}

// DiffRoutes 比较两份完整路由表（含治理状态与动作 ID）。
func DiffRoutes(want, got []Route) []string {
	want = NormalizeRoutes(want)
	got = NormalizeRoutes(got)
	var diffs []string
	max := len(want)
	if len(got) > max {
		max = len(got)
	}
	for i := 0; i < max; i++ {
		switch {
		case i >= len(want):
			diffs = append(diffs, "extra: "+routeLine(got[i]))
		case i >= len(got):
			diffs = append(diffs, "missing: "+routeLine(want[i]))
		case routeLine(want[i]) != routeLine(got[i]):
			diffs = append(diffs, "changed: want "+routeLine(want[i])+" got "+routeLine(got[i]))
		}
	}
	return diffs
}

func routeLine(r Route) string {
	line := r.Method + " " + r.Path
	if r.Governed {
		line += " [governed:" + r.Action + "]"
	}
	return line
}

// NormalizeBody 把任意 JSON 值变成可比较的通用树，并递归删除 IgnoreKeys。
// 只在夹具生成与比对时使用，不参与任何业务响应。
func NormalizeBody(v any, ignoreKeys []string) any {
	blob, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out any
	if err := json.Unmarshal(blob, &out); err != nil {
		return nil
	}
	if len(ignoreKeys) == 0 {
		return out
	}
	ignore := make(map[string]bool, len(ignoreKeys))
	for _, k := range ignoreKeys {
		ignore[k] = true
	}
	return dropKeys(out, ignore)
}

func dropKeys(v any, ignore map[string]bool) any {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			if ignore[k] {
				delete(x, k)
				continue
			}
			x[k] = dropKeys(child, ignore)
		}
		return x
	case []any:
		for i, child := range x {
			x[i] = dropKeys(child, ignore)
		}
		return x
	default:
		return v
	}
}

// CompareSample 断言一次实际响应符合样例。状态码、Content-Type 前缀与
// 忽略非契约字段后的响应体都必须一致。
func CompareSample(s Sample, status int, contentType string, body any) error {
	if status != s.Status {
		return fmt.Errorf("%s: status = %d, want %d", s.Name, status, s.Status)
	}
	if s.ContentType != "" && !strings.HasPrefix(contentType, s.ContentType) {
		return fmt.Errorf("%s: content-type = %q, want prefix %q", s.Name, contentType, s.ContentType)
	}
	want := dropKeys(NormalizeBody(s.Body, nil), keySet(s.IgnoreKeys))
	got := NormalizeBody(body, s.IgnoreKeys)
	if !jsonEqual(want, got) {
		return fmt.Errorf("%s: body mismatch\nwant: %s\ngot:  %s", s.Name, mustJSON(want), mustJSON(got))
	}
	return nil
}

func keySet(keys []string) map[string]bool {
	out := make(map[string]bool, len(keys))
	for _, k := range keys {
		out[k] = true
	}
	return out
}

func jsonEqual(a, b any) bool {
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return string(ab) == string(bb)
}

func mustJSON(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

// Load 读取一个契约文件。
func Load(path string) (*Fixture, error) {
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f Fixture
	if err := json.Unmarshal(blob, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	f.Routes = NormalizeRoutes(f.Routes)
	return &f, nil
}

// Save 原子写入契约文件：先写临时文件再 rename，避免中断留下半个夹具。
func Save(path string, f *Fixture) error {
	f.Version = 1
	f.Routes = NormalizeRoutes(f.Routes)
	sort.Slice(f.Samples, func(i, j int) bool { return f.Samples[i].Name < f.Samples[j].Name })
	if f.GeneratedAt == "" {
		f.GeneratedAt = time.Now().Format(time.RFC3339)
	}
	blob, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	blob = append(blob, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, blob, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
