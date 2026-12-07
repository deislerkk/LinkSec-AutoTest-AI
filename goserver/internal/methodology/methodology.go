// Package methodology 方法论文档加载器（M2-3）：agents/*.md + roles/*.yaml。
// 固定文件名分类：orchestrator*.md = 主代理，其余为子代理；YAML frontmatter 提供
// name/description/tools/max_iterations/kind。
// 前置条件铁律（授权前置/交接包/禁止嵌套委派）写入 orchestrator 正文，供 M2-4 中间件校验。
package methodology

import (
	"embed"
	"fmt"
	"sort"
	"strings"
)

//go:embed agents/*.md roles/*.yaml
var content embed.FS

// AgentSpec 智能体规范。
type AgentSpec struct {
	Name          string
	Description   string
	Tools         []string
	MaxIterations int
	Kind          string // subagent | orchestrator
	Body          string // 指令正文
	File          string
}

// RoleSpec 角色规范。
type RoleSpec struct {
	ID         string
	Name       string
	UserPrompt string
	Tools      []string
}

// parseFrontmatter 极简 YAML 子集解析（key: value / key: [a, b]；避免引入 yaml 依赖）。
func parseFrontmatter(fm string) (map[string]any, error) {
	out := map[string]any{}
	for _, line := range strings.Split(fm, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		i := strings.Index(line, ":")
		if i <= 0 {
			return nil, fmt.Errorf("非法 frontmatter 行：%s", line)
		}
		key := strings.TrimSpace(line[:i])
		val := strings.TrimSpace(line[i+1:])
		if strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]") {
			inner := strings.TrimSuffix(strings.TrimPrefix(val, "["), "]")
			var items []string
			for _, it := range strings.Split(inner, ",") {
				it = strings.Trim(strings.TrimSpace(it), `"`)
				if it != "" {
					items = append(items, it)
				}
			}
			out[key] = items
		} else {
			out[key] = strings.Trim(val, `"`)
		}
	}
	return out, nil
}

// LoadAgents 加载全部智能体 markdown。
func LoadAgents() ([]AgentSpec, error) {
	entries, err := content.ReadDir("agents")
	if err != nil {
		return nil, err
	}
	var out []AgentSpec
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".md") {
			continue
		}
		raw, err := content.ReadFile("agents/" + e.Name())
		if err != nil {
			return nil, err
		}
		spec := AgentSpec{File: e.Name(), Kind: "subagent", MaxIterations: 8}
		body := string(raw)
		if strings.HasPrefix(body, "---\n") {
			if idx := strings.Index(body[4:], "\n---"); idx > 0 {
				fm, err := parseFrontmatter(body[4 : 4+idx])
				if err != nil {
					return nil, fmt.Errorf("%s: %w", e.Name(), err)
				}
				spec.Name, _ = fm["name"].(string)
				spec.Description, _ = fm["description"].(string)
				if tools, ok := fm["tools"].([]string); ok {
					spec.Tools = tools
				}
				if mi, ok := fm["max_iterations"].(int); ok {
					spec.MaxIterations = mi
				}
				if kind, ok := fm["kind"].(string); ok && kind != "" {
					spec.Kind = kind
				}
				body = strings.TrimPrefix(body[4+idx+4:], "\n")
			}
		}
		if strings.HasPrefix(e.Name(), "orchestrator") {
			spec.Kind = "orchestrator"
		}
		if spec.Name == "" {
			spec.Name = strings.TrimSuffix(e.Name(), ".md")
		}
		spec.Body = body
		out = append(out, spec)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// LoadRoles 加载角色配置。
func LoadRoles() ([]RoleSpec, error) {
	raw, err := content.ReadFile("roles/roles.yaml")
	if err != nil {
		return nil, err
	}
	doc, err := parseFrontmatter(string(raw))
	if err != nil {
		return nil, err
	}
	_ = doc
	// roles.yaml 为两级结构（roles: [ {…} ]）；用行级解析：按缩进分组
	var out []RoleSpec
	var cur *RoleSpec
	flush := func() {
		if cur != nil && cur.ID != "" {
			out = append(out, *cur)
		}
		cur = nil
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(line, "  - id:") {
			flush()
			cur = &RoleSpec{ID: strings.Trim(strings.TrimPrefix(trimmed, "- id:"), ` "`)}
			continue
		}
		if cur == nil || !strings.HasPrefix(line, "    ") {
			continue
		}
		i := strings.Index(trimmed, ":")
		if i <= 0 {
			continue
		}
		key, val := strings.TrimSpace(trimmed[:i]), strings.TrimSpace(trimmed[i+1:])
		switch key {
		case "name":
			cur.Name = strings.Trim(val, `"`)
		case "user_prompt":
			cur.UserPrompt = strings.Trim(val, `"`)
		case "tools":
			val = strings.TrimSuffix(strings.TrimPrefix(val, "["), "]")
			for _, it := range strings.Split(val, ",") {
				it = strings.Trim(strings.TrimSpace(it), `"`)
				if it != "" {
					cur.Tools = append(cur.Tools, it)
				}
			}
		}
	}
	flush()
	return out, nil
}
