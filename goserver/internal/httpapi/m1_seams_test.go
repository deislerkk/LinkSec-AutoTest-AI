package httpapi

// M1-3/M1-5/M3-6/M2-1 验收：扫描接缝（fake 工具注入）/ 脏单元 flush / pentest 配置 / 非法状态流转 400。
import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestPentestProfileChoice M3-6：默认 aggressive（含 brute_force），任务书声明跳过爆破时回落 full_pentest。
func TestPentestProfileChoice(t *testing.T) {
	if p := pentestProfile("对 10.0.0.1 执行完整自动化渗透测试", "仅限该主机"); p != "aggressive" {
		t.Fatalf("默认应为 aggressive：%s", p)
	}
	for _, g := range []string{"对 10.0.0.1 仅扫描", "对 10.0.0.1 做扫描，不做爆破", "目标 10.0.0.1 只扫描不爆破"} {
		if p := pentestProfile(g, ""); p != "full_pentest" {
			t.Fatalf("%q 应回落 full_pentest：%s", g, p)
		}
	}
}

// TestVulnStatusIllegalFlow M2-1（F-FORK-2）：非法状态流转强制 400。
func TestVulnStatusIllegalFlow(t *testing.T) {
	s := newTestServer(t, []string{"echo"})
	// 直接注入一条 detected 漏洞
	s.engine.AddVulnForTest("v-test", "10.0.0.1", "detected")
	rec := internalReq(t, s, "POST", "/api/vulnerabilities/v-test/status",
		[]byte(`{"status":"exploited"}`))
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "非法状态流转") {
		t.Fatalf("detected→exploited 应 400：%d %s", rec.Code, rec.Body.String())
	}
	// 合法流转放行
	rec = internalReq(t, s, "POST", "/api/vulnerabilities/v-test/status",
		[]byte(`{"status":"confirmed"}`))
	if rec.Code != 200 {
		t.Fatalf("detected→confirmed 应 200：%d %s", rec.Code, rec.Body.String())
	}
}

// TestKvUnitDirtyFlush M1-5：脏标记语义（put 置脏、clearDirty 清脏、load 不脏）。
func TestKvUnitDirtyFlush(t *testing.T) {
	u := newKVUnit()
	if dirty, _ := u.dirtySnapshot(); dirty {
		t.Fatal("新单元不应脏")
	}
	u.put("k1", map[string]any{"a": 1})
	if dirty, snap := u.dirtySnapshot(); !dirty || len(snap) != 1 {
		t.Fatalf("put 后应脏且快照 1 条：%v %v", dirty, len(snap))
	}
	u.clearDirty()
	if dirty, _ := u.dirtySnapshot(); dirty {
		t.Fatal("clearDirty 后不应脏")
	}
	u.del("k1")
	if dirty, _ := u.dirtySnapshot(); !dirty {
		t.Fatal("del 后应脏")
	}
	u.clearDirty()
	u.load(map[string]json.RawMessage{"x": json.RawMessage(`{"a":1}`)})
	if dirty, _ := u.dirtySnapshot(); dirty {
		t.Fatal("load 后不应脏（初始装载不视为变更）")
	}
}

// TestAIAgentHonestToken M3-1：mock 报告生成不产生假 token 数值。
func TestAIAgentHonestToken(t *testing.T) {
	s := newTestServer(t, []string{"echo"})
	rec := internalReq(t, s, "GET", "/api/ai/tokens?scope=task", nil)
	if rec.Code != 200 {
		t.Fatalf("tokens 应 200：%d", rec.Code)
	}
	// 未触发任何 AI 报告生成时，task 维度不应存在 234/1993 假数据
	if strings.Contains(rec.Body.String(), `"prompt_tokens":234`) {
		t.Fatal("台账不应出现 234/1993 假 token")
	}
}

var _ = httptest.NewRecorder
