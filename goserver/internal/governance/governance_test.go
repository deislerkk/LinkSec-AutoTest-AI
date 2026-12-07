package governance

// M1-1 治理模块测试：全部门控 + 拒绝路径 + 审批生命周期（含伪造头/伪造 key）。
import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"linksec/goserver/internal/model"
)

func admin() *model.User { return &model.User{Username: "admin", Role: "admin", Status: "active"} }
func operator() *model.User {
	return &model.User{Username: "zhang.san", Role: "operator", Status: "active"}
}

func newTestPolicy(t *testing.T) (*Policy, *[]map[string]any) {
	var executed []map[string]any
	p := New(
		WithConverge(func(string) bool { return true }),
		WithRBACCheck(func(u *model.User, key string) bool { return true }),
		WithApprovalMode(func() bool { return true }),
	)
	p.Register(Action{Key: "c2_enabled", Display: "C2 指令下发", Risk: true}, func(ctx context.Context, in json.RawMessage, a *model.User) (Result, error) {
		var d map[string]any
		_ = json.Unmarshal(in, &d)
		executed = append(executed, d)
		return Result{OK: true, Code: 200, Body: map[string]any{"executed": true, "by": a.Username}}, nil
	})
	p.Register(Action{Key: "terminal_enabled", Display: "终端命令执行", Risk: true}, func(ctx context.Context, in json.RawMessage, a *model.User) (Result, error) {
		executed = append(executed, map[string]any{"cmd": string(in)})
		return Result{OK: true, Code: 200, Body: map[string]any{"output": "ok"}}, nil
	})
	return p, &executed
}

// TestDecideRejectionPaths 拒绝路径①：未登录/无权限/功能收敛关闭。
func TestDecideRejectionPaths(t *testing.T) {
	p, _ := newTestPolicy(t)
	ctx := context.Background()
	in := json.RawMessage(`{"command":"id","sid":"b2"}`)

	if d, reason, _ := p.Decide(ctx, "c2_enabled", nil, in); d != DecisionDeny || !strings.Contains(reason, "未登录") {
		t.Fatalf("未登录应 Deny：%v %s", d, reason)
	}

	p2 := New(WithConverge(func(string) bool { return true })) // RBAC 默认全拒
	p2.Register(Action{Key: "c2_enabled", Display: "C2", Risk: true}, func(ctx context.Context, in json.RawMessage, a *model.User) (Result, error) {
		return Result{OK: true}, nil
	})
	if d, reason, _ := p2.Decide(ctx, "c2_enabled", admin(), in); d != DecisionDeny || !strings.Contains(reason, "无权限") {
		t.Fatalf("RBAC 拒绝应 Deny：%v %s", d, reason)
	}

	p3 := New(WithConverge(func(string) bool { return false }),
		WithRBACCheck(func(*model.User, string) bool { return true }))
	p3.Register(Action{Key: "c2_enabled", Display: "C2", Risk: true}, func(ctx context.Context, in json.RawMessage, a *model.User) (Result, error) {
		return Result{OK: true}, nil
	})
	if d, reason, _ := p3.Decide(ctx, "c2_enabled", admin(), in); d != DecisionDeny || !strings.Contains(reason, "已禁用") {
		t.Fatalf("收敛关闭应 Deny：%v %s", d, reason)
	}
}

// TestDecideDangerousCmds 危险命令 11/11 拦截（合并 Go 7 条 + Python 基名黑名单）。
func TestDecideDangerousCmds(t *testing.T) {
	p, exec := newTestPolicy(t)
	ctx := context.Background()
	cases := []string{
		"rm -rf /", "rm -rf /*", "mkfs.ext4 /dev/sda1", "mke2fs /dev/sda1",
		"dd if=/dev/zero of=/dev/sda", "shred -f /dev/sda1", "truncate -s 0 /etc/passwd",
		"chattr +i /etc/shadow", "find / -name x -delete", "python3 -c \"shutil.rmtree('/etc')\"",
		"chmod -R 777 /",
	}
	for _, c := range cases {
		in, _ := json.Marshal(map[string]any{"command": c})
		if d, reason, _ := p.Decide(ctx, "terminal_enabled", admin(), in); d != DecisionDeny {
			t.Fatalf("危险命令应拦截：%s（决策 %v %s）", c, d, reason)
		}
	}
	// 正常命令放行（审批模式下 operator → Pending；admin 不免审 → Pending）
	in, _ := json.Marshal(map[string]any{"command": "id"})
	if d, _, _ := p.Decide(ctx, "terminal_enabled", admin(), in); d != DecisionPending {
		t.Fatalf("admin 不免审时应 Pending：%v", d)
	}
	if len(*exec) != 0 {
		t.Fatalf("不应有任何执行：%v", *exec)
	}
}

// TestApprovalLifecycle 审批生命周期 + 拒绝路径（operator 审批 403 / 自批 403 / 重复处理 400）。
func TestApprovalLifecycle(t *testing.T) {
	p, exec := newTestPolicy(t)
	ctx := context.Background()
	in := json.RawMessage(`{"command":"id","sid":"b2"}`)

	d, aid, err := p.Decide(ctx, "c2_enabled", operator(), in)
	if err != nil || d != DecisionPending || aid == "" {
		t.Fatalf("operator 高危动作应 Pending：%v %s %v", d, aid, err)
	}

	// 拒绝路径②：operator 不能审批
	if err := p.Approve(aid, operator()); err == nil || !strings.Contains(err.Error(), "管理员") {
		t.Fatalf("operator 审批应拒绝：%v", err)
	}
	// 拒绝路径③：admin 不能自批（admin 自己提交的单）
	_, aidSelf, _ := p.Decide(ctx, "c2_enabled", admin(), in)
	if err := p.Approve(aidSelf, admin()); err == nil || !strings.Contains(err.Error(), "职责分离") {
		t.Fatalf("admin 自批应拒绝: %v", err)
	}

	// admin 正常批准（operator 提交的单）
	if err := p.Approve(aid, admin()); err != nil {
		t.Fatalf("admin 批准失败：%v", err)
	}
	a, _ := p.Approval(aid)
	if a["status"] != "executing" || orStr(a["exec_key"], "") == "" {
		t.Fatalf("批准后应 executing + exec_key：%+v", a)
	}

	// 拒绝路径④：伪造 exec_key 不匹配 → 拒绝执行
	if _, err := p.Execute(ctx, aid, admin(), "FAKE-KEY"); err == nil || !strings.Contains(err.Error(), "exec_key") {
		t.Fatalf("伪造 key 应拒绝：%v", err)
	}
	// 正路径：正确 key 执行（或 key 空则按执行窗口内直连）
	res, err := p.Execute(ctx, aid, admin(), "")
	if err != nil || !res.OK {
		t.Fatalf("执行失败：%v %+v", err, res)
	}
	if len(*exec) != 1 {
		t.Fatalf("领域函数应执行一次：%v", *exec)
	}
	a, _ = p.Approval(aid)
	if a["status"] != "executed" || a["exec_key"] != nil {
		t.Fatalf("执行后应 executed + key 清空：%+v", a)
	}
	// 拒绝路径⑤：执行后重复 Execute（窗口已关）
	if _, err := p.Execute(ctx, aid, admin(), ""); err == nil {
		t.Fatal("重复执行应拒绝")
	}
}

// TestValidateExecKey 伪造 X-Approval-Exec 头精确匹配校验。
func TestValidateExecKey(t *testing.T) {
	p, _ := newTestPolicy(t)
	ctx := context.Background()
	if p.ValidateExecKey("NOT-A-REAL-EXEC-KEY") {
		t.Fatal("无匹配审批单时伪造头必须无效")
	}
	_, aid, _ := p.Decide(ctx, "c2_enabled", operator(), json.RawMessage(`{"command":"id"}`))
	if p.ValidateExecKey("ANY") {
		t.Fatal("审批单未批准时不应存在有效 key")
	}
	_ = p.Approve(aid, admin())
	a, _ := p.Approval(aid)
	key := orStr(a["exec_key"], "")
	if key == "" || !p.ValidateExecKey(key) {
		t.Fatal("批准后的真实 key 应校验通过")
	}
	if p.ValidateExecKey(key+"x") {
		t.Fatal("篡改后的 key 不应通过")
	}
}

// TestDenyPath 驳回路径。
func TestDenyPath(t *testing.T) {
	p, _ := newTestPolicy(t)
	ctx := context.Background()
	_, aid, _ := p.Decide(ctx, "c2_enabled", operator(), json.RawMessage(`{"command":"id"}`))
	if err := p.Deny(aid, admin()); err != nil {
		t.Fatalf("驳回失败：%v", err)
	}
	a, _ := p.Approval(aid)
	if a["status"] != "denied" {
		t.Fatalf("应 denied：%+v", a)
	}
	// 驳回后不可再批准
	if err := p.Approve(aid, admin()); err == nil {
		t.Fatal("已驳回审批单不应可再批准")
	}
}

// TestDangerCmdUnit 危险命令纯函数判定补充（find/rmtree/内联解释器/写目标）。
func TestDangerCmdUnit(t *testing.T) {
	p := New()
	bad := []string{
		"find / -name '*.log' -delete",
		"python3 -c 'import shutil; shutil.rmtree(\"/var/lib/x\")'",
		"echo x > /etc/passwd",
		"echo x >> /etc/shadow",
		"python3 -c \"import os; os.system('rm -rf /tmp/x')\"",
		"cp /dev/zero /dev/sda",
		"mv /etc /tmp/backup",
		"mkfs.xfs /dev/sdb1",
	}
	for _, c := range bad {
		if _, hit := p.dangerousCmd(c); !hit {
			t.Fatalf("应拦截：%s", c)
		}
	}
	good := []string{"id", "whoami", "ls -la /tmp", "cat /var/log/linksec.log", "nmap -sV 127.0.0.1"}
	for _, c := range good {
		if _, hit := p.dangerousCmd(c); hit {
			t.Fatalf("不应拦截：%s", c)
		}
	}
}
