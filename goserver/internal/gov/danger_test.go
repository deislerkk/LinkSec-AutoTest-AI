package gov

import "testing"

func TestDangerousCommand(t *testing.T) {
	danger := []string{
		"rm -rf /",
		"RM -RF /",
		"/bin/rm -rf /",
		"mkfs.ext4 /dev/sda",
		"dd if=/dev/zero of=/dev/sda",
		"shred -u secret",
		"chmod -R 777 /",
		"echo x > /etc/passwd",
		"echo x >> /etc/shadow",
		"find / -name '*.log' -delete",
		":(){ :|:& };:",
		"python3 -c \"import shutil; shutil.rmtree('/')\"",
		"cp /dev/zero /dev/sda",
		"mv /etc /tmp",
	}
	for _, cmd := range danger {
		if reason, bad := DangerousCommand(cmd); !bad {
			t.Errorf("DangerousCommand(%q) = safe, want denied", cmd)
		} else if reason == "" {
			t.Errorf("DangerousCommand(%q) returned empty reason", cmd)
		}
	}

	safe := []string{
		"",
		"ls -la",
		"echo hello",
		"curl -sS https://example.com",
		"cat /etc/hosts",
		"git status",
		"find /tmp -name '*.log'",
		"echo hi > /tmp/out.txt",
	}
	for _, cmd := range safe {
		if reason, bad := DangerousCommand(cmd); bad {
			t.Errorf("DangerousCommand(%q) = denied (%s), want safe", cmd, reason)
		}
	}
}
