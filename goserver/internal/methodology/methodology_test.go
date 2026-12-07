package methodology

import (
	"strings"
	"testing"
)

// TestLoadAgents M2-3 验收：13 子代理 + 3 主代理可加载，frontmatter 解析正确。
func TestLoadAgents(t *testing.T) {
	agents, err := LoadAgents()
	if err != nil {
		t.Fatal(err)
	}
	if len(agents) != 16 {
		t.Fatalf("应加载 16 个智能体（13 子 + 3 主），得到 %d", len(agents))
	}
	sub, orch := 0, 0
	threeLaws := false
	for _, a := range agents {
		if a.Kind == "orchestrator" {
			orch++
			if strings.Contains(a.Body, "禁止嵌套委派") && strings.Contains(a.Body, "授权前置") {
				threeLaws = true
			}
		} else {
			sub++
			if a.Description == "" || a.Body == "" {
				t.Fatalf("子代理 %s 缺 description/body", a.Name)
			}
			if strings.Contains(a.Body, "绝不猜测") == false {
				t.Fatalf("子代理 %s 应含输入前置条件铁律", a.Name)
			}
		}
	}
	if sub != 13 || orch != 3 {
		t.Fatalf("分类异常：sub=%d orch=%d", sub, orch)
	}
	if !threeLaws {
		t.Fatal("orchestrator 应含授权前置/禁止嵌套委派铁律")
	}
	// 工具白名单样例
	for _, a := range agents {
		if a.Name == "recon" && len(a.Tools) != 2 {
			t.Fatalf("recon 工具白名单异常：%v", a.Tools)
		}
		if a.Name == "opsec-evasion" && len(a.Tools) != 0 {
			t.Fatalf("opsec-evasion 应为空工具白名单：%v", a.Tools)
		}
	}
}

// TestLoadRoles 角色配置加载（user_prompt + 工具白名单）。
func TestLoadRoles(t *testing.T) {
	roles, err := LoadRoles()
	if err != nil {
		t.Fatal(err)
	}
	if len(roles) != 3 {
		t.Fatalf("应加载 3 个角色，得到 %d", len(roles))
	}
	found := false
	for _, r := range roles {
		if r.ID == "vuln-verifier" && r.UserPrompt != "" && len(r.Tools) == 3 {
			found = true
		}
	}
	if !found {
		t.Fatalf("vuln-verifier 角色解析异常：%+v", roles)
	}
}
