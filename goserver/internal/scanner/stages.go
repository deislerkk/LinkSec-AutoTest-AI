package scanner

import (
	"fmt"
	"strings"
	"time"

	"linksec/goserver/internal/model"
)

// stageTable 是阶段策略表：阶段 ID → 实现。
// 新增一个扫描阶段只加一行，编排循环不需要 switch（阶段顺序在 Profiles 里）。
var stageTable = map[string]func(*stageRun){
	"discovery":    (*stageRun).discovery,
	"port_scan":    (*stageRun).portScan,
	"service_enum": (*stageRun).serviceEnum,
	"vuln_scan":    (*stageRun).vulnScan,
	"web_scan":     (*stageRun).webScan,
	"brute_force":  (*stageRun).bruteForce,
	"ai_analysis":  (*stageRun).aiAnalysis,
	"report":       (*stageRun).report,
}

// stageRun 是一个阶段的可变视图。
// 阶段代码拿不到共享 *model.Scan：读走只读快照，写走引擎锁，
// 因此快照永远看到完整的值，而不是被并发改写的对象。
type stageRun struct {
	engine    *Engine
	run       *Run
	id        string
	view      model.Scan // 阶段开始时的只读快照
	nmapFlags string
}

func (r *stageRun) target() string      { return r.view.Target }
func (r *stageRun) hosts() []model.Host { return r.view.Hosts }

func (r *stageRun) log(level, msg string) { r.engine.log(r.id, level, msg) }

func (r *stageRun) warn(msg string) { r.engine.log(r.id, "warn", msg) }

func (r *stageRun) aborted() bool { return r.run.ctx.Err() != nil }

func (r *stageRun) setHosts(hosts []model.Host) {
	r.engine.update(r.id, func(sc *model.Scan) { sc.Hosts = hosts })
	r.view.Hosts = hosts
}

func (r *stageRun) skip(stage string) {
	r.engine.update(r.id, func(sc *model.Scan) { sc.SkippedStages = append(sc.SkippedStages, stage) })
}

func (r *stageRun) useTools(names ...string) {
	r.engine.update(r.id, func(sc *model.Scan) { sc.ToolsUsed = append(sc.ToolsUsed, names...) })
}

func (r *stageRun) addFinding(f Finding) {
	v, ok := r.engine.registerVuln(r.id, f)
	if !ok {
		return
	}
	r.view.VulnIDs = append(r.view.VulnIDs, v.ID)
}

// exec 记录命令行并执行。timeout=0 表示用引擎默认超时。
func (r *stageRun) exec(tool string, timeout time.Duration, args ...string) Output {
	if timeout <= 0 {
		timeout = r.engine.timeout
	}
	cmd := Command{Tool: tool, Args: args, Timeout: timeout}
	r.log("run", "$ "+cmd.String())
	return r.engine.exec.Run(r.run.ctx, cmd)
}

// logReturnCode 把非零退出码写成 warn（stderr 截断，避免日志爆炸）。
func (r *stageRun) logReturnCode(what string, out Output) {
	if out.Failed() {
		r.warn(fmt.Sprintf("%s返回码 %d：%s", what, out.ExitCode, trunc(out.Stderr, 200)))
	}
}

// ── 阶段实现 ─────────────────────────────────────────────────────────

func (r *stageRun) discovery() {
	if r.engine.tools.Path("nmap") == "" {
		r.warn("nmap 未安装，跳过主机发现")
		r.skip("discovery")
		return
	}
	out := r.exec("nmap", 120*time.Second, "-sn", "--open", "-T4", r.target(), "-oG", "-")
	if r.aborted() {
		return
	}
	r.logReturnCode("主机发现", out)
	hosts := parseGrepableHosts(out.Stdout)
	if len(hosts) == 0 {
		// 目标写死也要留下一台主机，后续阶段才有目标可扫。
		hosts = []model.Host{{IP: r.target(), Hostname: r.target(), Ports: []model.Port{}}}
	}
	r.setHosts(hosts)
	r.useTools("nmap-discovery")
	r.log("ok", fmt.Sprintf("主机发现完成：%d 台主机在线", len(hosts)))
}

func (r *stageRun) portScan() {
	if r.engine.tools.Path("nmap") == "" {
		r.warn("nmap 未安装，跳过端口扫描")
		r.skip("port_scan")
		return
	}
	args := []string{r.target(), "-oX", "-"}
	if flags := strings.TrimSpace(r.nmapFlags); flags != "" {
		args = append(args, strings.Fields(flags)...)
	} else {
		args = append(args, "-T4", "--top-ports", "1000")
	}
	out := r.exec("nmap", 0, args...)
	if r.aborted() {
		return
	}
	r.logReturnCode("端口扫描", out)
	hosts, err := parseNmapXML([]byte(out.Stdout))
	if err == nil && len(hosts) > 0 {
		r.setHosts(mergeHosts(r.hosts(), hosts))
	}
	r.useTools("nmap-portscan")
	r.log("ok", fmt.Sprintf("端口扫描完成：%d 台主机", len(r.hosts())))
}

func (r *stageRun) serviceEnum() {
	found := servicesByHost(r.hosts())
	ran := false

	if hosts := found["smb"]; len(hosts) > 0 && r.engine.tools.Path("enum4linux") != "" {
		for _, ip := range hosts[:min(3, len(hosts))] {
			out := r.exec("enum4linux", 60*time.Second, "-a", ip)
			if r.aborted() {
				return
			}
			if strings.Contains(out.Stdout, "Null session") || strings.Contains(out.Stdout, "null session") {
				r.warn(ip + " SMB 空会话（Null Session）可访问")
			}
		}
		ran = true
	} else if len(found["smb"]) > 0 {
		r.warn("enum4linux 未安装，跳过 SMB 枚举")
	}

	if hosts := found["ftp"]; len(hosts) > 0 && r.engine.tools.Path("nmap") != "" {
		args := append([]string{"-p", "21", "--script", "ftp-anon,ftp-syst"}, hosts[:min(5, len(hosts))]...)
		out := r.exec("nmap", 60*time.Second, args...)
		if r.aborted() {
			return
		}
		if strings.Contains(out.Stdout, "Anonymous FTP login allowed") {
			r.addFinding(Finding{
				Host: hosts[0], Key: "ftp-anon", Name: "FTP 匿名登录开放", Source: "ftp-anon",
				CVSS: 7.5, Severity: "high",
				Description: "FTP 匿名登录开放：" + hosts[0] + ":21",
				Remediation: "禁用 FTP 匿名访问，改用 SFTP",
			})
		}
		ran = true
	}

	if ran {
		r.useTools("service-enum")
		r.log("ok", "服务枚举阶段完成")
		return
	}
	r.skip("service_enum")
	r.warn("服务枚举未执行：无匹配服务或工具缺失（未记录 tools_used）")
}

func (r *stageRun) vulnScan() {
	ran := false
	if r.engine.tools.Path("nmap") != "" && len(r.hosts()) > 0 {
		if !r.nmapVulnScripts() {
			return
		}
		ran = true
	}
	if r.engine.tools.Path("nuclei") != "" && len(r.hosts()) > 0 {
		out := r.exec("nuclei", 0, "-u", r.target(), "-severity", "critical,high,medium", "-silent")
		if r.aborted() {
			return
		}
		for _, f := range parseNuclei(out.Stdout, r.target()) {
			r.addFinding(f)
		}
		ran = true
	} else if r.engine.tools.Path("nuclei") == "" {
		r.warn("nuclei 未安装，跳过模板漏洞扫描")
	}

	if ran {
		r.useTools("vuln-scan")
		return
	}
	r.skip("vuln_scan")
	r.warn("漏洞扫描未执行：无在线主机或 nmap/nuclei 缺失（未记录 tools_used）")
}

// nmapVulnScripts 返回 false 表示扫描已被中止。
func (r *stageRun) nmapVulnScripts() bool {
	scripts := "vuln,smb-vuln-ms17-010,ssl-heartbleed,http-shellshock,http-csrf,http-sql-injection,ftp-anon"
	out := r.exec("nmap", 0, "-p-", "--script", scripts, "-oX", "-", r.hosts()[0].IP)
	if r.aborted() {
		return false
	}
	r.logReturnCode("NSE 扫描", out)
	findings, err := parseNmapVulnXML([]byte(out.Stdout))
	if err != nil {
		return true
	}
	for _, f := range findings {
		r.addFinding(f)
	}
	return true
}

func (r *stageRun) webScan() {
	targets := webTargets(r.hosts())
	if len(targets) == 0 {
		r.log("info", "未发现 HTTP/HTTPS 服务，跳过 Web 扫描")
		return
	}
	ran := false
	for _, url := range targets[:min(5, len(targets))] {
		if r.engine.tools.Path("whatweb") != "" {
			out := r.exec("whatweb", 30*time.Second, "-a", "3", url)
			if r.aborted() {
				return
			}
			if out.Stdout != "" {
				r.log("info", "[WhatWeb] "+url+": "+trunc(out.Stdout, 200))
			}
			ran = true
		}
		if r.engine.tools.Path("nikto") != "" {
			out := r.exec("nikto", 180*time.Second, "-h", url, "-Tuning", "123457890", "-maxtime", "120s")
			if r.aborted() {
				return
			}
			for _, f := range parseNikto(out.Stdout, url) {
				r.addFinding(f)
			}
			ran = true
		}
	}
	if ran {
		r.useTools("web-scan")
		r.log("ok", fmt.Sprintf("Web 扫描完成（%d 个目标）", len(targets)))
		return
	}
	r.skip("web_scan")
	r.warn("Web 扫描未执行：whatweb/nikto/gobuster 均缺失（未记录 tools_used）")
}

func (r *stageRun) bruteForce() {
	if r.engine.tools.Path("hydra") == "" {
		r.warn("hydra 未安装，跳过弱口令爆破")
		r.skip("brute_force")
		return
	}
	found := servicesByHost(r.hosts())
	ran := false
	for _, ip := range found["ssh"] {
		out := r.exec("hydra", 120*time.Second,
			"-l", "root", "-P", "/usr/share/wordlists/rockyou.txt", "-t", "4", "-f", ip, "ssh", "-q")
		if r.aborted() {
			return
		}
		if user, pass, ok := parseHydra(out.Stdout); ok {
			r.addFinding(Finding{
				Host: ip, Key: "weak-cred", Name: "SSH/22 弱口令", Source: "hydra",
				CVSS: 8.0, Severity: "high",
				Description: fmt.Sprintf("发现弱口令：用户名 %s，密码 %s", user, pass),
				Remediation: "修改弱口令并启用密钥认证",
			})
		}
		ran = true
	}
	if ran {
		r.useTools("hydra-brute")
		r.log("ok", "弱口令爆破阶段完成")
		return
	}
	r.skip("brute_force")
	r.warn("弱口令爆破未执行：无 SSH/FTP 目标（未记录 tools_used）")
}

func (r *stageRun) aiAnalysis() {
	r.log("info", fmt.Sprintf("[%s] 由 AI 编排层处理", StageNames["ai_analysis"]))
}

func (r *stageRun) report() {
	r.log("info", fmt.Sprintf("[%s] 由 AI 编排层处理", StageNames["report"]))
}
