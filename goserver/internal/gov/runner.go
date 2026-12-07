package gov

import (
	"context"
	"errors"
	"os/exec"
	"time"
)

// Runner 是终端命令的执行接缝。
//
// 治理与领域逻辑不直接调用 os/exec：测试注入假实现即可验证「审批通过后
// 真的执行了一次」，不必在测试机上跑真实命令（机器不会被测试卡死）。
type Runner interface {
	Run(ctx context.Context, command string) (string, error)
}

// ShellRunner 是生产实现：/bin/sh -c，带超时与 WaitDelay。
type ShellRunner struct {
	Timeout time.Duration // 0 = 不额外设限（仍受 ctx 约束）
}

// Run 执行命令并返回合并输出。
func (r ShellRunner) Run(ctx context.Context, command string) (string, error) {
	if r.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.Timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", command)
	// 命令退出后若仍持有 stdout/stderr 管道，WaitDelay 兜底回收，避免挂死。
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// ErrDenied 是执行阶段被治理规则拒绝的错误（与决策阶段同源）。
type ErrDenied struct {
	Action string
	Reason string
}

func (e *ErrDenied) Error() string { return e.Reason }

// IsDenied 判断错误是否为治理拒绝。
func IsDenied(err error) bool {
	var d *ErrDenied
	return errors.As(err, &d)
}

// ErrApprovalRequired 表示动作在当下策略下必须走审批，不能直接执行。
// 它只在 Execute（非审批路径）出现；审批路径应使用 ExecuteApproved。
type ErrApprovalRequired struct{ Action string }

func (e *ErrApprovalRequired) Error() string { return "动作需要审批：" + e.Action }
