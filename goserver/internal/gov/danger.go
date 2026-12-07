package gov

import (
	"path"
	"strings"
)

// 危险命令规则（与 Python 基线 backend/app.py:_dangerous_cmd 对齐）。
//
// 这是一个保守的黑名单，不是沙箱：命中即拒绝，且不允许通过审批豁免。
// 规则是数据，改规则不需要动裁决逻辑；表驱动测试覆盖每条分支。
var (
	// 首命令黑名单（取命令首个 token 的 basename，大小写不敏感）。
	dangerousCommands = []string{
		"rm", "mkfs", "mkfs.ext4", "mkfs.ext3", "mkfs.xfs", "mkfs.btrfs",
		"mke2fs", "dd", "shred", "truncate", "chattr", "lsattr",
		"shutdown", "reboot", "poweroff", "halt", "format", "fdisk",
		"parted", "wipefs", "chmod", "chown", "chgrp",
	}

	// 破坏性重定向目标：出现 > / >> 且命中目标时拒绝。
	dangerousRedirectTargets = []string{
		"/etc/passwd", "/etc/shadow", "/etc/sudoers", "/dev/sd", "/dev/hd", "/dev/nvme",
	}

	// 破坏性片段：按子串匹配。
	dangerousFragments = []string{
		":(){",                          // fork 炸弹
		"cp /dev/zero",                  // 覆写磁盘
		"mv / /", "mv /etc", "mv /root", // 搬走关键目录
		"os.system('rm", `os.system("rm`, `subprocess.run(["rm`, "rmtree", // 内联解释器删除
	}
)

// DangerousCommand 判断一条命令是否命中危险规则。
// 命中时返回可直接展示给用户的拒绝理由。
func DangerousCommand(cmd string) (string, bool) {
	// 与 Python 基线相比收紧一处：整体小写后再匹配，避免大小写绕过。
	low := strings.ToLower(strings.TrimSpace(cmd))
	if low == "" {
		return "", false
	}
	if base := path.Base(firstWord(low)); base != "" {
		for _, danger := range dangerousCommands {
			if base == danger {
				return dangerReason(danger), true
			}
		}
	}
	for _, frag := range dangerousFragments {
		if strings.Contains(low, frag) {
			return dangerReason(frag), true
		}
	}
	if strings.Contains(low, "find") && strings.Contains(low, " -delete") {
		return dangerReason("find -delete"), true
	}
	if strings.Contains(low, ">") {
		for _, target := range dangerousRedirectTargets {
			if strings.Contains(low, target) {
				return dangerReason("> " + target), true
			}
		}
	}
	return "", false
}

func dangerReason(rule string) string {
	return "命令包含危险操作，已拦截（命中规则：" + rule + "）"
}

// firstWord 取命令的首个 token（去掉首尾引号），等价 shlex.split(cmd)[0]。
func firstWord(cmd string) string {
	s := strings.TrimLeft(cmd, " \t\r\n")
	if s == "" {
		return ""
	}
	var quote rune
	for i, r := range s {
		if quote != 0 {
			if r == quote {
				quote = 0
			}
			continue
		}
		switch r {
		case '\'', '"':
			quote = r
		case ' ', '\t', '\r', '\n':
			return strings.Trim(s[:i], `"'`)
		}
	}
	return strings.Trim(s, `"'`)
}
