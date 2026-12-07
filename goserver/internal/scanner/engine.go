// Package scanner 是扫描引擎：编排阶段、调用工具、解析输出、登记漏洞。
//
// 对外只有两个扫描方法：
//
//	Start(req) *Run                启动一次扫描
//	Snapshot(id) (model.Scan, bool) 取一份值拷贝视图
//
// 内部由四块组成：编排与状态策略（本文件）、工具执行接缝（executor.go）、
// 纯解析函数（parse.go）、漏洞登记与评分（vuln.go）。
//
// 所有权：扫描状态只被扫描 goroutine 在引擎锁内修改，外部永远拿不到共享
// *model.Scan，所以并发快照、SSE 与 JSON 序列化不会与写入竞争。
package scanner

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"linksec/goserver/internal/model"
)

const tsLayout = "2006-01-02T15:04:05"

// toolNames 是扫描可能用到的工具（工具巡检与阶段决策共用）。
var toolNames = []string{"nmap", "masscan", "nikto", "hydra", "enum4linux",
	"whatweb", "gobuster", "smbclient", "nuclei", "subfinder", "ffuf", "sqlmap", "curl"}

// StageNames 阶段显示名。
var StageNames = map[string]string{
	"discovery": "主机发现 (Nmap Ping)", "port_scan": "端口扫描 + 服务识别",
	"service_enum": "服务深度枚举", "vuln_scan": "漏洞扫描 (Nmap NSE + Nuclei)",
	"web_scan": "Web 应用扫描 (Nikto + WhatWeb)", "brute_force": "弱口令爆破 (Hydra)",
	"ai_analysis": "AI 攻击链分析", "report": "报告生成",
}

// Profile 扫描配置：显示名、阶段序列、nmap 参数。
type Profile struct {
	Name      string
	Stages    []string
	NmapFlags string
}

// Profiles 扫描配置 → 阶段。
var Profiles = map[string]Profile{
	"quick_recon":   {"快速侦察", []string{"discovery", "port_scan"}, "-T4 --top-ports 1000"},
	"full_pentest":  {"全面渗透", []string{"discovery", "port_scan", "service_enum", "vuln_scan", "web_scan", "ai_analysis", "report"}, "-T4 -p- --min-rate 5000"},
	"aggressive":    {"激进模式", []string{"discovery", "port_scan", "service_enum", "vuln_scan", "web_scan", "brute_force", "ai_analysis", "report"}, "-T5 -p- --min-rate 10000"},
	"stealth":       {"隐匿模式", []string{"discovery", "port_scan", "service_enum", "vuln_scan", "report"}, "-T2 -sS --top-ports 500"},
	"web_app_audit": {"Web应用审计", []string{"port_scan", "service_enum", "web_scan", "vuln_scan", "ai_analysis", "report"}, "-T4 -p 80,443,8080,8443,8888,3000,5000,9090"},
}

// Recorder 是扫描引擎向状态模块报告记录变更的接缝。
// 引擎只说明「哪条记录变了」，何时落盘由状态模块决定（ADR-0002）。
type Recorder interface {
	ScanChanged(s *model.Scan)
	ScanLogAppended(scanID string, seq int, entry model.LogEntry)
	VulnChanged(v *model.Vuln)
}

// Request 是一次扫描请求。
type Request struct {
	Target  string
	Profile string
}

// Options 装配扫描引擎。零值 → 生产实现。
type Options struct {
	Executor Executor      // 工具执行接缝
	Tools    Toolbox       // 工具探针接缝
	Timeout  time.Duration // 单条命令默认超时
	Now      func() time.Time
}

// Engine 扫描引擎。并发安全：所有状态都在 mu 内读写。
type Engine struct {
	exec    Executor
	tools   Toolbox
	timeout time.Duration
	now     func() time.Time

	recorder atomic.Value // Recorder；启动装载完成后装配

	mu     sync.Mutex
	scans  map[string]*scanState
	order  []string // 扫描创建顺序
	vulns  map[string]*model.Vuln
	nextID int
}

// scanState 是引擎私有的扫描状态：外部只能拿到 view 的值拷贝。
type scanState struct {
	view   model.Scan
	cancel context.CancelFunc
	done   chan struct{}
}

// NewEngine 用生产依赖创建引擎。
func NewEngine() *Engine { return NewEngineWith(Options{}) }

// NewEngineWith 用给定依赖创建引擎。测试注入假 Executor / 假 Toolbox，
// 扫描全程不产生任何真实进程。
func NewEngineWith(o Options) *Engine {
	if o.Executor == nil {
		o.Executor = OSExecutor{}
	}
	if o.Tools == nil {
		o.Tools = NewSystemToolbox(o.Executor, toolNames)
	}
	if o.Timeout <= 0 {
		o.Timeout = 600 * time.Second
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Engine{
		exec: o.Executor, tools: o.Tools, timeout: o.Timeout, now: o.Now,
		scans: map[string]*scanState{}, vulns: map[string]*model.Vuln{},
	}
}

// SetRecorder 装配状态写穿接缝（启动装载完成后调用一次）。
func (e *Engine) SetRecorder(r Recorder) { e.recorder.Store(r) }

func (e *Engine) rec() Recorder {
	if v := e.recorder.Load(); v != nil {
		return v.(Recorder)
	}
	return nil
}

func (e *Engine) recordScan(s *model.Scan) {
	if r := e.rec(); r != nil {
		r.ScanChanged(s)
	}
}

func (e *Engine) recordLog(scanID string, seq int, entry model.LogEntry) {
	if r := e.rec(); r != nil {
		r.ScanLogAppended(scanID, seq, entry)
	}
}

func (e *Engine) recordVuln(v *model.Vuln) {
	if r := e.rec(); r != nil {
		r.VulnChanged(v)
	}
}

// Tools 返回工具探针：扫描阶段与工具巡检共用同一事实来源。
func (e *Engine) Tools() Toolbox { return e.tools }

// Run 是一次扫描的句柄：等待完成或中止，不暴露内部状态。
type Run struct {
	ID     string
	engine *Engine
	state  *scanState
	ctx    context.Context
	cancel context.CancelFunc
}

// Done 在扫描结束时关闭。
func (r *Run) Done() <-chan struct{} { return r.state.done }

// Wait 等待扫描结束并返回最终快照；ctx 结束时返回当前快照。
func (r *Run) Wait(ctx context.Context) model.Scan {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-r.state.done:
	case <-ctx.Done():
	}
	view, _ := r.engine.Snapshot(r.ID)
	return view
}

// Start 创建并启动一次扫描。扫描在后台 goroutine 中执行，
// 调用方通过 Run.Done / Run.Wait 等待，通过 Snapshot 读进度。
func (e *Engine) Start(req Request) *Run {
	plan, known := Profiles[req.Profile]
	if !known {
		plan = Profiles["full_pentest"]
	}
	ctx, cancel := context.WithCancel(context.Background())
	run := &Run{engine: e, ctx: ctx, cancel: cancel}

	// 每次扫描前重新 LookPath：装完工具后不必重启进程。
	e.tools.Refresh()

	e.mu.Lock()
	e.nextID++
	run.ID = fmt.Sprintf("%08x", e.nextID)
	run.state = &scanState{
		view: model.Scan{
			ID: run.ID, Target: req.Target, Profile: req.Profile, ProfileName: plan.Name,
			Status: "running", Stages: []model.ScanStage{}, Logs: []model.LogEntry{},
			Hosts: []model.Host{}, VulnIDs: []string{}, ToolsUsed: []string{},
			SkippedStages: []string{}, StartedAt: e.now().Format(tsLayout),
		},
		cancel: cancel,
		done:   make(chan struct{}),
	}
	e.scans[run.ID] = run.state
	e.order = append(e.order, run.ID)
	e.mu.Unlock()

	e.log(run.ID, "info", "LinkSec·AutoTest AI 引擎初始化 — 工具链检测中…")
	available := e.tools.Snapshot()
	var avail, missing []string
	for _, t := range toolNames {
		if available[t] != "" {
			avail = append(avail, t)
		} else {
			missing = append(missing, t)
		}
	}
	e.log(run.ID, "ok", fmt.Sprintf("可用工具：%s", strings.Join(avail, ", ")))
	if len(missing) > 0 {
		e.log(run.ID, "warn", fmt.Sprintf("未检测到工具（跳过对应阶段）：%s", strings.Join(missing, ", ")))
	}
	e.log(run.ID, "info", fmt.Sprintf("扫描配置：%s | 目标：%s", plan.Name, req.Target))
	if view, ok := e.Snapshot(run.ID); ok {
		e.recordScan(&view)
	}

	go e.execute(run)
	return run
}

// Stop 请求中止扫描（取消工具进程并停在阶段边界）。
func (e *Engine) Stop(id string) bool {
	e.mu.Lock()
	st := e.scans[id]
	e.mu.Unlock()
	if st == nil {
		return false
	}
	st.cancel()
	return true
}

// Shutdown 取消全部运行中的扫描并等待它们停在阶段边界。
// 服务关闭时先调它，扫描 goroutine 不会在存储关闭之后继续写记录。
func (e *Engine) Shutdown(ctx context.Context) {
	e.mu.Lock()
	var running []*scanState
	for _, st := range e.scans {
		if st.view.Status == "running" || st.view.Status == "pending" {
			st.cancel()
			running = append(running, st)
		}
	}
	e.mu.Unlock()
	for _, st := range running {
		select {
		case <-st.done:
		case <-ctx.Done():
			return
		}
	}
}

// Snapshot 返回扫描的值拷贝视图；ok=false 表示不存在。
func (e *Engine) Snapshot(id string) (model.Scan, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := e.scans[id]
	if st == nil {
		return model.Scan{}, false
	}
	return cloneScan(st.view), true
}

// Snapshots 返回全部扫描的值拷贝（按创建顺序）。
func (e *Engine) Snapshots() []model.Scan {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]model.Scan, 0, len(e.order))
	for _, id := range e.order {
		if st := e.scans[id]; st != nil {
			out = append(out, cloneScan(st.view))
		}
	}
	return out
}

// MarkInterrupted 把上次进程退出时仍在运行的扫描标记为中断，
// 返回被标记的数量。重启后不可能继续扫描，这个策略由引擎自己拥有。
func (e *Engine) MarkInterrupted() int {
	e.mu.Lock()
	var changed []model.Scan
	for _, id := range e.order {
		st := e.scans[id]
		if st == nil || (st.view.Status != "running" && st.view.Status != "pending") {
			continue
		}
		st.view.Status = "interrupted"
		st.view.FinishedAt = e.now().Format(tsLayout)
		changed = append(changed, cloneScan(st.view))
	}
	e.mu.Unlock()
	for i := range changed {
		e.recordScan(&changed[i])
	}
	return len(changed)
}

// SetScans 从存储恢复扫描（启动装载）。恢复不触发记录变更。
func (e *Engine) SetScans(m map[string]*model.Scan) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for id, sc := range m {
		cp := cloneScan(*sc)
		e.scans[id] = &scanState{view: cp, cancel: func() {}, done: closedDone()}
		e.order = append(e.order, id)
		e.absorbIDLocked(id)
	}
	sort.Strings(e.order)
}

// SetVulns 从存储恢复漏洞（启动装载）。
func (e *Engine) SetVulns(m map[string]*model.Vuln) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for id, v := range m {
		cp := *v
		e.vulns[id] = &cp
		e.absorbIDLocked(id)
	}
}

// Vulns 返回全部漏洞的值拷贝（按 ID 排序）。
func (e *Engine) Vulns() []model.Vuln {
	e.mu.Lock()
	out := make([]model.Vuln, 0, len(e.vulns))
	for _, v := range e.vulns {
		out = append(out, *v)
	}
	e.mu.Unlock()
	sortVulns(out)
	return out
}

// Vuln 返回单条漏洞的值拷贝。
func (e *Engine) Vuln(id string) (model.Vuln, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	v, ok := e.vulns[id]
	if !ok {
		return model.Vuln{}, false
	}
	return *v, true
}

// AddVuln 外部登记漏洞（Agent 验证记录）。
func (e *Engine) AddVuln(v *model.Vuln) {
	if v == nil {
		return
	}
	cp := *v
	cp.DiscoveredAt = e.now().Format(tsLayout)
	e.mu.Lock()
	e.vulns[cp.ID] = &cp
	e.absorbIDLocked(cp.ID)
	e.mu.Unlock()
	e.recordVuln(&cp)
}

// SetVulnStatus 迁移漏洞状态。状态机与漏洞记录同居一个模块，
// handler 只负责把错误映射成 HTTP 码。
func (e *Engine) SetVulnStatus(id, status string) (model.Vuln, error) {
	if !vulnStatuses[status] {
		return model.Vuln{}, ErrBadVulnStatus
	}
	e.mu.Lock()
	v, ok := e.vulns[id]
	if !ok {
		e.mu.Unlock()
		return model.Vuln{}, ErrNoVuln
	}
	v.Status = status
	cp := *v
	e.mu.Unlock()
	e.recordVuln(&cp)
	return cp, nil
}

// ── 内部：状态写入 ────────────────────────────────────────────────

// mutate 在锁内修改扫描并返回值拷贝。record 决定是否报告元数据变更。
func (e *Engine) mutate(id string, fn func(*model.Scan)) (model.Scan, bool) {
	e.mu.Lock()
	st := e.scans[id]
	if st == nil {
		e.mu.Unlock()
		return model.Scan{}, false
	}
	fn(&st.view)
	cp := cloneScan(st.view)
	e.mu.Unlock()
	return cp, true
}

func (e *Engine) update(id string, fn func(*model.Scan)) {
	if cp, ok := e.mutate(id, fn); ok {
		e.recordScan(&cp)
	}
}

func (e *Engine) log(id, level, msg string) {
	entry := model.LogEntry{TS: e.now().Format(tsLayout), Level: level, Message: msg}
	e.mu.Lock()
	st := e.scans[id]
	if st == nil {
		e.mu.Unlock()
		return
	}
	st.view.Logs = append(st.view.Logs, entry)
	seq := len(st.view.Logs) - 1
	e.mu.Unlock()
	e.recordLog(id, seq, entry)
}

// registerVuln 分配 ID、入库并关联扫描（单一把锁，ID 不会重复）。
func (e *Engine) registerVuln(scanID string, f Finding) (model.Vuln, bool) {
	e.mu.Lock()
	st := e.scans[scanID]
	if st == nil {
		e.mu.Unlock()
		return model.Vuln{}, false
	}
	e.nextID++
	v := model.Vuln{
		ID: fmt.Sprintf("v-%08x", e.nextID), ScanID: scanID, Name: f.Name, CVE: f.Key,
		CVSS: f.CVSS, Severity: f.Severity, Service: f.Source, Host: f.Host,
		Description: f.Description, Remediation: f.Remediation, Status: "detected",
		Source: f.Source, DiscoveredAt: e.now().Format(tsLayout),
	}
	e.vulns[v.ID] = &v
	st.view.VulnIDs = append(st.view.VulnIDs, v.ID)
	scanCopy := cloneScan(st.view)
	e.mu.Unlock()

	e.recordVuln(&v)
	e.recordScan(&scanCopy)
	cp := v
	return cp, true
}

func (e *Engine) vulnsFor(ids []string) []model.Vuln {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]model.Vuln, 0, len(ids))
	for _, id := range ids {
		if v := e.vulns[id]; v != nil {
			out = append(out, *v)
		}
	}
	return out
}

// absorbIDLocked 让装载的 ID 占用号段，避免新扫描/漏洞复用已存在的 ID。
func (e *Engine) absorbIDLocked(id string) {
	hex := strings.TrimPrefix(id, "v-")
	n, err := strconv.ParseInt(hex, 16, 64)
	if err == nil && int(n) > e.nextID {
		e.nextID = int(n)
	}
}

// ── 内部：编排与终态策略 ──────────────────────────────────────────

// StatusInput 是判定扫描终态所需的计数。
type StatusInput struct {
	ToolStages int // 含工具的阶段数（不含 ai_analysis / report）
	ToolsUsed  int // 实际执行过的工具数
	Warnings   int // 日志里的 warn 条数
}

// ResolveStatus 把执行计数映射到扫描终态（v3.12 语义）。
// 这是一张可枚举、可断言的表，不再是散落在阶段末尾的 if。
func ResolveStatus(in StatusInput) string {
	switch {
	case in.ToolStages > 0 && in.ToolsUsed == 0:
		return "failed"
	case in.Warnings > 0:
		return "completed_with_warnings"
	default:
		return "completed"
	}
}

// execute 是扫描 goroutine：按 profile 逐阶段执行，阶段实现查 stageTable。
func (e *Engine) execute(run *Run) {
	defer close(run.state.done)
	view, ok := e.Snapshot(run.ID)
	if !ok {
		return
	}
	plan, known := Profiles[view.Profile]
	if !known {
		plan = Profiles["full_pentest"]
	}
	total := len(plan.Stages)
	for i, stageID := range plan.Stages {
		if run.ctx.Err() != nil {
			break
		}
		impl, ok := stageTable[stageID]
		if !ok {
			continue
		}
		startedAt := e.now().Format(tsLayout)
		e.update(run.ID, func(sc *model.Scan) {
			sc.Stages = append(sc.Stages, model.ScanStage{
				ID: stageID, Name: StageNames[stageID], Status: "running", StartedAt: startedAt,
			})
			sc.Progress = i * 100 / total
		})
		e.log(run.ID, "run", fmt.Sprintf("▶ [%s] 开始…", StageNames[stageID]))

		// 每个阶段拿到自己的只读快照；写入统一走引擎锁。
		if snap, ok := e.Snapshot(run.ID); ok {
			sr := &stageRun{engine: e, run: run, id: run.ID, view: snap, nmapFlags: plan.NmapFlags}
			func() {
				defer func() {
					if rec := recover(); rec != nil {
						e.log(run.ID, "err", fmt.Sprintf("阶段异常：%v", rec))
					}
				}()
				impl(sr)
			}()
		}
		e.finishStage(run.ID, stageID, (i+1)*100/total)
	}
	if run.ctx.Err() != nil {
		e.update(run.ID, func(sc *model.Scan) {
			sc.Status = "stopped"
			sc.FinishedAt = e.now().Format(tsLayout)
		})
		e.log(run.ID, "warn", "扫描已被用户中止")
		return
	}
	e.finalize(run.ID)
}

func (e *Engine) finishStage(id, stageID string, progress int) {
	finishedAt := e.now().Format(tsLayout)
	e.update(id, func(sc *model.Scan) {
		for i := len(sc.Stages) - 1; i >= 0; i-- {
			if sc.Stages[i].ID == stageID {
				sc.Stages[i].Status = "done"
				sc.Stages[i].FinishedAt = finishedAt
				break
			}
		}
		sc.Progress = progress
	})
}

func (e *Engine) finalize(id string) {
	view, ok := e.Snapshot(id)
	if !ok {
		return
	}
	score := riskScore(e.vulnsFor(view.VulnIDs))
	warnings := countWarnings(view.Logs)
	toolStages := 0
	for _, st := range view.Stages {
		if st.ID != "ai_analysis" && st.ID != "report" {
			toolStages++
		}
	}
	status := ResolveStatus(StatusInput{
		ToolStages: toolStages, ToolsUsed: len(view.ToolsUsed), Warnings: warnings,
	})
	e.update(id, func(sc *model.Scan) {
		sc.SkippedStages = dedup(sc.SkippedStages)
		sc.Warnings = warnings
		sc.RiskScore = score
		sc.Progress = 100
		sc.Status = status
		sc.FinishedAt = e.now().Format(tsLayout)
	})
	if status == "failed" {
		e.log(id, "err", "扫描失败：无任何工具实际执行（工具缺失或目标不可达）。请先通过「工具巡检」修复缺失工具后重试")
		return
	}
	e.log(id, "ok", fmt.Sprintf("✅ 扫描完成。发现主机 %d 台，漏洞 %d 个，风险评分 %.1f/10",
		len(view.Hosts), len(view.VulnIDs), score))
}

// ── 内部：值拷贝与工具函数 ────────────────────────────────────────

func cloneScan(s model.Scan) model.Scan {
	cp := s
	cp.Stages = append([]model.ScanStage(nil), s.Stages...)
	cp.Logs = append([]model.LogEntry(nil), s.Logs...)
	cp.VulnIDs = append([]string(nil), s.VulnIDs...)
	cp.ToolsUsed = append([]string(nil), s.ToolsUsed...)
	cp.SkippedStages = append([]string(nil), s.SkippedStages...)
	cp.Hosts = make([]model.Host, len(s.Hosts))
	for i, h := range s.Hosts {
		cp.Hosts[i] = h
		cp.Hosts[i].Ports = append([]model.Port(nil), h.Ports...)
	}
	return cp
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func countWarnings(logs []model.LogEntry) int {
	n := 0
	for _, l := range logs {
		if l.Level == "warn" {
			n++
		}
	}
	return n
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func closedDone() chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}
