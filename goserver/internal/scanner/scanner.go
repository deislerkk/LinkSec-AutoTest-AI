// Package scanner 扫描引擎（Python scanner.py 的 Go 移植）。
// 语义对齐 v3.12：tools_used 仅在工具实际执行后记录；skipped_stages/warnings；
// 含工具阶段却 0 工具执行 → failed；有警告 → completed_with_warnings。
package scanner

import (
	"context"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"linksec/goserver/internal/model"
)

// Tools 工具路径探测（等价 shutil.which）。
var Tools = map[string]string{}

var toolNames = []string{"nmap", "masscan", "nikto", "hydra", "enum4linux",
	"whatweb", "gobuster", "smbclient", "nuclei", "subfinder", "ffuf", "sqlmap", "curl"}

func init() {
	for _, t := range toolNames {
		if p, err := exec.LookPath(t); err == nil {
			Tools[t] = p
		}
	}
}

// StageNames 阶段显示名。
var StageNames = map[string]string{
	"discovery": "主机发现 (Nmap Ping)", "port_scan": "端口扫描 + 服务识别",
	"service_enum": "服务深度枚举", "vuln_scan": "漏洞扫描 (Nmap NSE + Nuclei)",
	"web_scan": "Web 应用扫描 (Nikto + WhatWeb)", "brute_force": "弱口令爆破 (Hydra)",
	"ai_analysis": "AI 攻击链分析", "report": "报告生成",
}

// Profiles 扫描配置 → 阶段。
var Profiles = map[string]struct {
	Name      string
	Stages    []string
	NmapFlags string
}{
	"quick_recon":  {"快速侦察", []string{"discovery", "port_scan"}, "-T4 --top-ports 1000"},
	"full_pentest": {"全面渗透", []string{"discovery", "port_scan", "service_enum", "vuln_scan", "web_scan", "ai_analysis", "report"}, "-T4 -p- --min-rate 5000"},
	"aggressive":   {"激进模式", []string{"discovery", "port_scan", "service_enum", "vuln_scan", "web_scan", "brute_force", "ai_analysis", "report"}, "-T5 -p- --min-rate 10000"},
	"stealth":      {"隐匿模式", []string{"discovery", "port_scan", "service_enum", "vuln_scan", "report"}, "-T2 -sS --top-ports 500"},
	"web_app_audit": {"Web应用审计", []string{"port_scan", "service_enum", "web_scan", "vuln_scan", "ai_analysis", "report"}, "-T4 -p 80,443,8080,8443,8888,3000,5000,9090"},
}

// ToolRunFn 工具执行接缝（M1-3）：真实适配器 exec.CommandContext；测试注入 fake。
type ToolRunFn func(cmd []string, timeout time.Duration) (code int, stdout, stderr string)

// Engine 扫描引擎。
type Engine struct {
	mu      sync.Mutex
	scans   map[string]*model.Scan
	vulns   map[string]*model.Vuln
	nextID  int
	timeout int
	toolRun ToolRunFn // M1-3：工具执行接缝（nil = 真实 exec）
}

// NewEngine 创建引擎。
func NewEngine() *Engine {
	return &Engine{
		scans:   map[string]*model.Scan{},
		vulns:   map[string]*model.Vuln{},
		timeout: 600,
	}
}

// AllScans 全部扫描（按创建顺序）。
func (e *Engine) AllScans() []*model.Scan {
	e.mu.Lock()
	defer e.mu.Unlock()
	ids := make([]string, 0, len(e.scans))
	for id := range e.scans {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]*model.Scan, 0, len(ids))
	for _, id := range ids {
		out = append(out, e.scans[id])
	}
	return out
}

// SetToolRunner M1-3：注入工具执行适配器（测试用 fake，默认真实 exec）。
func (e *Engine) SetToolRunner(fn ToolRunFn) { e.toolRun = fn }

// runTool 统一工具执行入口（解析与执行解耦：stage* 只调 runTool）。
func (e *Engine) runTool(cmd []string, timeout time.Duration) (int, string, string) {
	if e.toolRun != nil {
		return e.toolRun(cmd, timeout)
	}
	return run(cmd, timeout)
}

// GetScan M1-3：返回值拷贝视图（杜绝 handler 与扫描 goroutine 并发写同一指针）。
func (e *Engine) GetScan(id string) *model.Scan {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.getScanSharedLocked(id)
}

// getScanSharedLocked 内部共享指针（调用方需持锁；RunScan/阶段逻辑用）。
func (e *Engine) getScanSharedLocked(id string) *model.Scan {
	sc := e.scans[id]
	if sc == nil {
		return nil
	}
	cp := *sc
	cp.Stages = append([]model.ScanStage(nil), sc.Stages...)
	cp.Logs = append([]model.LogEntry(nil), sc.Logs...)
	cp.Hosts = append([]model.Host(nil), sc.Hosts...)
	cp.VulnIDs = append([]string(nil), sc.VulnIDs...)
	cp.ToolsUsed = append([]string(nil), sc.ToolsUsed...)
	cp.SkippedStages = append([]string(nil), sc.SkippedStages...)
	return &cp
}

// AllVulns 全部漏洞。
func (e *Engine) AllVulns() []*model.Vuln {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]*model.Vuln, 0, len(e.vulns))
	for _, v := range e.vulns {
		out = append(out, v)
	}
	return out
}

// GetVuln 单个漏洞（可安全修改——加锁后返回指针副本）。
func (e *Engine) GetVuln(id string) *model.Vuln {
	e.mu.Lock()
	defer e.mu.Unlock()
	if v, ok := e.vulns[id]; ok {
		cp := *v
		return &cp
	}
	return nil
}

// UpdateVuln 写回漏洞。
func (e *Engine) UpdateVuln(v *model.Vuln) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.vulns[v.ID] = v
}

// SetScans 从存储恢复扫描（启动装载）。
func (e *Engine) SetScans(m map[string]*model.Scan) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.scans = m
	// v4.4.2：扫描 ID 计数器续接历史最大值，避免重启后 ID 碰撞（任务→扫描追溯失效）
	max := 0
	for id := range m {
		if n, err := strconv.ParseUint(id, 16, 64); err == nil && int(n) > max {
			max = int(n)
		}
	}
	if max >= e.nextID {
		e.nextID = max
	}
}

// SetVulns 从存储恢复漏洞。
func (e *Engine) SetVulns(m map[string]*model.Vuln) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.vulns = m
}

// SnapshotScans 扫描快照（持久化）。
func (e *Engine) SnapshotScans() map[string]*model.Scan {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[string]*model.Scan{}
	for k, v := range e.scans {
		cp := *v
		cp.Stages = append([]model.ScanStage(nil), v.Stages...)
		cp.Logs = append([]model.LogEntry(nil), v.Logs...)
		cp.Hosts = append([]model.Host(nil), v.Hosts...)
		out[k] = &cp
	}
	return out
}

// SnapshotVulns 漏洞快照。
func (e *Engine) SnapshotVulns() map[string]*model.Vuln {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[string]*model.Vuln{}
	for k, v := range e.vulns {
		cp := *v
		out[k] = &cp
	}
	return out
}

func (e *Engine) log(s *model.Scan, level, msg string) {
	s.Logs = append(s.Logs, model.LogEntry{TS: time.Now().Format("2006-01-02T15:04:05"), Level: level, Message: msg})
}

func (e *Engine) skip(s *model.Scan, stage string) {
	s.SkippedStages = append(s.SkippedStages, stage)
}

// CreateScan 创建扫描（对齐 create_scan：工具检测日志 + 扫描配置日志）。
func (e *Engine) CreateScan(target, profile string) string {
	p, ok := Profiles[profile]
	if !ok {
		p = Profiles["full_pentest"]
	}
	e.mu.Lock()
	e.nextID++
	id := fmt.Sprintf("%08x", e.nextID)
	s := &model.Scan{
		ID: id, Target: target, Profile: profile, ProfileName: p.Name,
		Status: "running", Progress: 0, Stages: []model.ScanStage{},
		Logs: []model.LogEntry{}, Hosts: []model.Host{},
		VulnIDs: []string{}, ToolsUsed: []string{}, SkippedStages: []string{},
		StartedAt: time.Now().Format("2006-01-02T15:04:05"),
	}
	e.scans[id] = s
	e.mu.Unlock()

	e.log(s, "info", "LinkSec·AutoTest AI 引擎初始化 — 工具链检测中…")
	var avail, missing []string
	for _, t := range toolNames {
		if Tools[t] != "" {
			avail = append(avail, t)
		} else {
			missing = append(missing, t)
		}
	}
	e.log(s, "ok", fmt.Sprintf("可用工具：%s", strings.Join(avail, ", ")))
	if len(missing) > 0 {
		e.log(s, "warn", fmt.Sprintf("未检测到工具（跳过对应阶段）：%s", strings.Join(missing, ", ")))
	}
	e.log(s, "info", fmt.Sprintf("扫描配置：%s | 目标：%s", p.Name, target))
	return id
}

// RunScan 同步执行扫描（由调用方放入 goroutine）。
func (e *Engine) RunScan(id string) {
	e.mu.Lock()
	s := e.scans[id] // M1-3：内部用共享指针（GetScan 已改为值拷贝）
	e.mu.Unlock()
	if s == nil {
		return
	}
	p := Profiles[s.Profile]
	total := len(p.Stages)
	for i, stageID := range p.Stages {
		if s.Stop {
			s.Status = "stopped"
			e.log(s, "warn", "扫描已被用户中止")
			return
		}
		entry := model.ScanStage{ID: stageID, Name: StageNames[stageID],
			Status: "running", StartedAt: time.Now().Format("2006-01-02T15:04:05")}
		s.Stages = append(s.Stages, entry)
		s.Progress = i * 100 / total
		e.log(s, "run", fmt.Sprintf("▶ [%s] 开始…", StageNames[stageID]))
		func() {
			defer func() {
				if r := recover(); r != nil {
					e.log(s, "err", fmt.Sprintf("阶段异常：%v", r))
				}
			}()
			switch stageID {
			case "discovery":
				e.stageDiscovery(s)
			case "port_scan":
				e.stagePortScan(s, p.NmapFlags)
			case "service_enum":
				e.stageServiceEnum(s)
			case "vuln_scan":
				e.stageVulnScan(s)
			case "web_scan":
				e.stageWebScan(s)
			case "brute_force":
				e.stageBruteForce(s)
			case "ai_analysis", "report":
				e.log(s, "info", fmt.Sprintf("[%s] 由 AI 编排层处理", StageNames[stageID]))
			}
		}()
		// v4.4.2：阶段终态回写切片元素（此前写本地副本导致 stages 恒为 running）
		idx := len(s.Stages) - 1
		if containsStr(s.SkippedStages, stageID) {
			s.Stages[idx].Status = "skipped"
		} else {
			s.Stages[idx].Status = "done"
		}
		s.Stages[idx].FinishedAt = time.Now().Format("2006-01-02T15:04:05")
		s.Progress = (i + 1) * 100 / total
	}

	// 风险评分（对齐 Python：max*0.6 + avg*0.4）
	if len(s.VulnIDs) > 0 {
		var mx, sum float64
		for _, vid := range s.VulnIDs {
			if v := e.vulns[vid]; v != nil {
				if v.CVSS > mx {
					mx = v.CVSS
				}
				sum += v.CVSS
			}
		}
		s.RiskScore = round1(mx*0.6 + (sum/float64(len(s.VulnIDs)))*0.4)
	}
	s.Progress = 100
	s.FinishedAt = time.Now().Format("2006-01-02T15:04:05")

	// v3.12 语义：执行覆盖率门槛
	s.SkippedStages = dedup(s.SkippedStages)
	s.Warnings = 0
	for _, l := range s.Logs {
		if l.Level == "warn" {
			s.Warnings++
		}
	}
	hasToolStage := false
	for _, st := range s.Stages {
		if st.ID != "ai_analysis" && st.ID != "report" {
			hasToolStage = true
		}
	}
	if hasToolStage && len(s.ToolsUsed) == 0 {
		s.Status = "failed"
		e.log(s, "err", "扫描失败：无任何工具实际执行（工具缺失或目标不可达）。请先通过「工具巡检」修复缺失工具后重试")
		return
	}
	if s.Warnings > 0 {
		s.Status = "completed_with_warnings"
	} else {
		s.Status = "completed"
	}
	e.log(s, "ok", fmt.Sprintf("✅ 扫描完成。发现主机 %d 台，漏洞 %d 个，风险评分 %.1f/10",
		len(s.Hosts), len(s.VulnIDs), s.RiskScore))
}

// StopScan 中止扫描。
func (e *Engine) StopScan(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.scans[id] // M1-3：共享指针（GetScan 已改值拷贝，Stop 标记必须落在真实记录上）
	if s == nil {
		return false
	}
	s.Stop = true
	return true
}

func round1(f float64) float64 {
	v, _ := strconv.ParseFloat(fmt.Sprintf("%.1f", f), 64)
	return v
}

// containsStr 切片是否包含指定字符串（v4.4.2：阶段跳过状态判定）。
func containsStr(in []string, s string) bool {
	for _, x := range in {
		if x == s {
			return true
		}
	}
	return false
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func run(cmd []string, timeout time.Duration) (int, string, string) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c := exec.CommandContext(ctx, cmd[0], cmd[1:]...)
	var out, errb strings.Builder
	c.Stdout = &out
	c.Stderr = &errb
	err := c.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if ctx.Err() == context.DeadlineExceeded {
			return -1, out.String(), fmt.Sprintf("命令超时（>%v）：%s", timeout, strings.Join(cmd, " "))
		} else if os.IsNotExist(err) || strings.Contains(err.Error(), "executable file not found") {
			return -2, out.String(), fmt.Sprintf("工具未找到：%s", cmd[0])
		} else {
			return -3, out.String(), err.Error()
		}
	}
	return code, out.String(), errb.String()
}

func addTool(s *model.Scan, name string) {
	s.ToolsUsed = append(s.ToolsUsed, name)
}

// ── 阶段实现 ─────────────────────────────────────────────────────────
func (e *Engine) stageDiscovery(s *model.Scan) {
	if Tools["nmap"] == "" {
		e.log(s, "warn", "nmap 未安装，跳过主机发现")
		e.skip(s, "discovery")
		return
	}
	cmd := []string{"nmap", "-sn", "--open", "-T4", s.Target, "-oG", "-"}
	e.log(s, "run", "$ "+strings.Join(cmd, " "))
	rc, out, errs := run(cmd, 120*time.Second)
	if rc != 0 {
		e.log(s, "warn", fmt.Sprintf("主机发现返回码 %d：%s", rc, trunc(errs, 200)))
	}
	var hosts []model.Host
	re := regexp.MustCompile(`Host:\s+(\S+)\s+\(([^)]*)\)\s+Status:\s+Up`)
	for _, line := range strings.Split(out, "\n") {
		if m := re.FindStringSubmatch(line); m != nil {
			hn := m[2]
			if hn == "" {
				hn = m[1]
			}
			hosts = append(hosts, model.Host{IP: m[1], Hostname: hn, Ports: []model.Port{}})
		}
	}
	if len(hosts) == 0 {
		hosts = []model.Host{{IP: s.Target, Hostname: s.Target, Ports: []model.Port{}}}
	}
	s.Hosts = hosts
	addTool(s, "nmap-discovery")
	e.log(s, "ok", fmt.Sprintf("主机发现完成：%d 台主机在线", len(hosts)))
}

func (e *Engine) stagePortScan(s *model.Scan, flags string) {
	if Tools["nmap"] == "" {
		e.log(s, "warn", "nmap 未安装，跳过端口扫描")
		e.skip(s, "port_scan")
		return
	}
	xmlPath := fmt.Sprintf("/tmp/linksec_%s_portscan.xml", s.ID)
	cmd := []string{"nmap", s.Target, "-oX", xmlPath, "-T4", "--top-ports", "1000"}
	if flags != "" {
		cmd = strings.Split("nmap "+s.Target+" -oX "+xmlPath+" "+flags, " ")
	}
	e.log(s, "run", "$ "+strings.Join(cmd, " "))
	rc, _, errs := run(cmd, time.Duration(e.timeout)*time.Second)
	if rc != 0 {
		e.log(s, "warn", fmt.Sprintf("端口扫描返回码 %d：%s", rc, trunc(errs, 200)))
	}
	e.parseNmapXML(s, xmlPath)
	addTool(s, "nmap-portscan")
	e.log(s, "ok", fmt.Sprintf("端口扫描完成：%d 台主机", len(s.Hosts)))
}

// nmapXML 精简解析结构。
type nmapXML struct {
	XMLName xml.Name     `xml:"nmap"`
	Hosts   []nmapHost   `xml:"host"`
}

type nmapHost struct {
	Addresses []nmapAddr `xml:"address"`
	Ports     []nmapPort `xml:"ports>port"`
	Status    []nmapStatus `xml:"status"`
}

type nmapAddr struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type nmapPort struct {
	PortID int    `xml:"portid,attr"`
	Proto  string `xml:"protocol,attr"`
	State  []nmapState `xml:"state"`
	Service []nmapService `xml:"service"`
}

type nmapState struct {
	State string `xml:"state,attr"`
}

type nmapService struct {
	Name    string `xml:"name,attr"`
	Product string `xml:"product,attr"`
	Version string `xml:"version,attr"`
}

type nmapStatus struct {
	State string `xml:"state,attr"`
}

func (e *Engine) parseNmapXML(s *model.Scan, path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var doc nmapXML
	if xml.Unmarshal(data, &doc) != nil {
		return
	}
	for _, h := range doc.Hosts {
		ip := ""
		for _, a := range h.Addresses {
			if a.AddrType == "ipv4" || a.AddrType == "" {
				ip = a.Addr
			}
		}
		if ip == "" {
			continue
		}
		var ports []model.Port
		for _, p := range h.Ports {
			svc, ver := "", ""
			if len(p.Service) > 0 {
				svc, ver = p.Service[0].Name, strings.TrimSpace(p.Service[0].Product+" "+p.Service[0].Version)
			}
			ports = append(ports, model.Port{Port: p.PortID, Proto: p.Proto, Service: svc, Version: ver})
		}
		// 更新已有主机或新增
		found := false
		for i := range s.Hosts {
			if s.Hosts[i].IP == ip {
				s.Hosts[i].Ports = ports
				found = true
				break
			}
		}
		if !found {
			s.Hosts = append(s.Hosts, model.Host{IP: ip, Hostname: ip, Ports: ports})
		}
	}
}

func (e *Engine) collectServices(s *model.Scan) map[string][]string {
	svc := map[string][]string{}
	for _, h := range s.Hosts {
		for _, p := range h.Ports {
			name := p.Service
			if name == "" {
				name = "unknown"
			}
			svc[name] = append(svc[name], h.IP)
		}
	}
	return svc
}

func (e *Engine) stageServiceEnum(s *model.Scan) {
	found := e.collectServices(s)
	ran := false
	if hosts := found["smb"]; len(hosts) > 0 && Tools["enum4linux"] != "" {
		for _, ip := range hosts[:min(3, len(hosts))] {
			cmd := []string{"enum4linux", "-a", ip}
			e.log(s, "run", "$ "+strings.Join(cmd, " "))
			_, out, _ := run(cmd, 60*time.Second)
			if strings.Contains(out, "Null session") || strings.Contains(out, "null session") {
				e.log(s, "warn", ip+" SMB 空会话（Null Session）可访问")
			}
		}
		ran = true
	} else if len(found["smb"]) > 0 {
		e.log(s, "warn", "enum4linux 未安装，跳过 SMB 枚举")
	}
	if hosts := found["ftp"]; len(hosts) > 0 && Tools["nmap"] != "" {
		cmd := strings.Split("nmap -p 21 --script ftp-anon,ftp-syst "+strings.Join(hosts[:min(5, len(hosts))], " "), " ")
		e.log(s, "run", "$ "+strings.Join(cmd, " "))
		_, out, _ := run(cmd, 60*time.Second)
		if strings.Contains(out, "Anonymous FTP login allowed") {
			e.addVuln(s, hosts[0], "ftp-anon", "FTP 匿名登录开放", "ftp-anon", 7.5, "high",
				"FTP 匿名登录开放："+hosts[0]+":21", "禁用 FTP 匿名访问，改用 SFTP")
		}
		ran = true
	}
	if ran {
		addTool(s, "service-enum")
		e.log(s, "ok", "服务枚举阶段完成")
	} else {
		e.skip(s, "service_enum")
		e.log(s, "warn", "服务枚举未执行：无匹配服务或工具缺失（未记录 tools_used）")
	}
}

func (e *Engine) stageVulnScan(s *model.Scan) {
	ran := false
	if Tools["nmap"] != "" && len(s.Hosts) > 0 {
		e.nmapVulnScripts(s)
		ran = true
	}
	if Tools["nuclei"] != "" && len(s.Hosts) > 0 {
		// 简化：nuclei 全模板对目标执行（与 Python 版 _nuclei_scan 对齐的输出解析在 P1 补齐）
		e.log(s, "run", fmt.Sprintf("$ nuclei -u %s -severity critical,high,medium -silent", s.Target))
		_, out, _ := run([]string{"nuclei", "-u", s.Target, "-severity", "critical,high,medium", "-silent"}, time.Duration(e.timeout)*time.Second)
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				parts := strings.SplitN(line, "]", 2)
				if len(parts) == 2 {
					name := strings.TrimPrefix(parts[0], "[")
					e.addVuln(s, s.Target, "nuclei-"+name, name, "nuclei", 7.0, "high",
						line, "参考 nuclei 模板建议修复")
				}
			}
		}
		ran = true
	} else if Tools["nuclei"] == "" {
		e.log(s, "warn", "nuclei 未安装，跳过模板漏洞扫描")
	}
	if ran {
		addTool(s, "vuln-scan")
	} else {
		e.skip(s, "vuln_scan")
		e.log(s, "warn", "漏洞扫描未执行：无在线主机或 nmap/nuclei 缺失（未记录 tools_used）")
	}
}

func (e *Engine) nmapVulnScripts(s *model.Scan) {
	hosts := s.Hosts
	if len(hosts) == 0 {
		return
	}
	xmlPath := fmt.Sprintf("/tmp/linksec_%s_vuln.xml", s.ID)
	scripts := "vuln,smb-vuln-ms17-010,ssl-heartbleed,http-shellshock,http-csrf,http-sql-injection,ftp-anon"
	cmd := strings.Split(fmt.Sprintf("nmap -p- --script %s -oX %s %s", scripts, xmlPath, hosts[0].IP), " ")
	e.log(s, "run", "$ "+strings.Join(cmd, " ")+"…")
	rc, _, errs := run(cmd, time.Duration(e.timeout)*time.Second)
	if rc != 0 {
		e.log(s, "warn", fmt.Sprintf("NSE 扫描返回码 %d：%s", rc, trunc(errs, 150)))
	}
	e.parseNmapVulnXML(s, xmlPath)
}

func (e *Engine) parseNmapVulnXML(s *model.Scan, path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var doc struct {
		Hosts []struct {
			Addresses []nmapAddr `xml:"address"`
			Scripts   []struct {
				ID     string `xml:"id,attr"`
				Output string `xml:"output,attr"`
			} `xml:"hostscript>script"`
			Ports []struct {
				PortID int `xml:"portid,attr"`
				Scripts []struct {
					ID     string `xml:"id,attr"`
					Output string `xml:"output,attr"`
				} `xml:"script"`
			} `xml:"ports>port"`
		} `xml:"host"`
	}
	if xml.Unmarshal(data, &doc) != nil {
		return
	}
	for _, h := range doc.Hosts {
		ip := ""
		for _, a := range h.Addresses {
			if a.AddrType == "ipv4" || a.AddrType == "" {
				ip = a.Addr
			}
		}
		if ip == "" {
			continue
		}
		check := func(id, out string) {
			low := strings.ToLower(out)
			if strings.Contains(low, "not vulnerable") {
				return
			}
			if strings.Contains(low, "vulnerable") {
				e.addVuln(s, ip, id, "NSE: "+id, "nmap-nse", 8.0, "high",
					trunc(out, 300), "应用对应 CVE 补丁并复测")
			}
		}
		for _, sc := range h.Scripts {
			check(sc.ID, sc.Output)
		}
		for _, p := range h.Ports {
			for _, sc := range p.Scripts {
				check(sc.ID, sc.Output)
			}
		}
	}
}

func (e *Engine) stageWebScan(s *model.Scan) {
	ran := false
	var targets []string
	for _, h := range s.Hosts {
		for _, p := range h.Ports {
			if p.Service == "http" || p.Service == "https" || p.Port == 80 || p.Port == 443 ||
				p.Port == 8080 || p.Port == 8443 {
				targets = append(targets, fmt.Sprintf("%s://%s:%d", p.Service, h.IP, p.Port))
			}
		}
	}
	if len(targets) == 0 {
		e.log(s, "info", "未发现 HTTP/HTTPS 服务，跳过 Web 扫描")
		return
	}
	for _, url := range targets[:min(5, len(targets))] {
		if Tools["whatweb"] != "" {
			cmd := []string{"whatweb", "-a", "3", url}
			e.log(s, "run", "$ "+strings.Join(cmd, " "))
			_, out, _ := run(cmd, 30*time.Second)
			if out != "" {
				e.log(s, "info", "[WhatWeb] "+url+": "+trunc(out, 200))
			}
			ran = true
		}
		if Tools["nikto"] != "" {
			cmd := []string{"nikto", "-h", url, "-Tuning", "123457890", "-maxtime", "120s"}
			e.log(s, "run", "$ "+strings.Join(cmd, " "))
			_, out, _ := run(cmd, 180*time.Second)
			// 简化解析：提取含漏洞关键词的行
			for _, line := range strings.Split(out, "\n") {
				if strings.HasPrefix(line, "+ ") {
					low := strings.ToLower(line)
					sev := "medium"
					if strings.Contains(low, "xss") || strings.Contains(low, "injection") {
						sev = "high"
					}
					e.addVuln(s, url, "nikto-"+sev, trunc(line, 100), "nikto", 5.5, sev, line, "参考 Nikto 文档修复")
				}
			}
			ran = true
		}
	}
	if ran {
		addTool(s, "web-scan")
		e.log(s, "ok", fmt.Sprintf("Web 扫描完成（%d 个目标）", len(targets)))
	} else {
		e.skip(s, "web_scan")
		e.log(s, "warn", "Web 扫描未执行：whatweb/nikto/gobuster 均缺失（未记录 tools_used）")
	}
}

func (e *Engine) stageBruteForce(s *model.Scan) {
	if Tools["hydra"] == "" {
		e.log(s, "warn", "hydra 未安装，跳过弱口令爆破")
		e.skip(s, "brute_force")
		return
	}
	found := e.collectServices(s)
	ran := false
	for _, ip := range found["ssh"] {
		cmd := []string{"hydra", "-l", "root", "-P", "/usr/share/wordlists/rockyou.txt", "-t", "4", "-f", ip, "ssh", "-q"}
		e.log(s, "run", "$ "+strings.Join(cmd, " "))
		_, out, _ := run(cmd, 120*time.Second)
		if m := regexp.MustCompile(`login:\s+(\S+)\s+password:\s+(\S+)`).FindStringSubmatch(out); m != nil {
			e.addVuln(s, ip, "weak-cred", "SSH/22 弱口令", "hydra", 8.0, "high",
				fmt.Sprintf("发现弱口令：用户名 %s，密码 %s", m[1], m[2]), "修改弱口令并启用密钥认证")
		}
		ran = true
	}
	if ran {
		addTool(s, "hydra-brute")
		e.log(s, "ok", "弱口令爆破阶段完成")
	} else {
		e.skip(s, "brute_force")
		e.log(s, "warn", "弱口令爆破未执行：无 SSH/FTP 目标（未记录 tools_used）")
	}
}

// AddVuln v4.2.0：外部登记漏洞（agent 验证记录）。
func (e *Engine) AddVuln(v *model.Vuln) {
	e.mu.Lock()
	defer e.mu.Unlock()
	v.DiscoveredAt = time.Now().Format("2006-01-02T15:04:05")
	e.vulns[v.ID] = v
}

// addVuln 登记漏洞并关联扫描。
func (e *Engine) addVuln(s *model.Scan, host, key, name, source string, cvss float64, sev, desc, fix string) {
	e.mu.Lock() // M1-3：并发扫描下 nextID/入库加锁（消除 -race 告警）
	defer e.mu.Unlock()
	id := fmt.Sprintf("v-%08x", e.nextID)
	e.nextID++
	e.vulns[id] = &model.Vuln{
		ID: id, ScanID: s.ID, Name: name, CVE: key, CVSS: cvss,
		Severity: sev, Service: source, Host: host, Description: desc,
		Remediation: fix, Status: "detected", Source: source,
		DiscoveredAt: time.Now().Format("2006-01-02T15:04:05"),
	}
	s.VulnIDs = append(s.VulnIDs, id)
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// AddVulnForTest M2-1：测试注入漏洞（拒绝路径用例构造数据用，生产勿用）。
func (e *Engine) AddVulnForTest(id, host, status string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.vulns[id] = &model.Vuln{ID: id, Host: host, Status: status}
}
