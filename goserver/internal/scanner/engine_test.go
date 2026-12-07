package scanner_test

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"linksec/goserver/internal/model"
	"linksec/goserver/internal/scanner"
	"linksec/goserver/internal/scanner/scannertest"
)

// 扫描测试的资源上限：假执行器每次测试只该被调用个位数次。
// 超过就直接 panic，测试失败而不是在机器上跑真实工具。
const (
	testWaitTimeout = 5 * time.Second
	maxTestRecords  = 4096
)

const portXML = `<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22"><service name="ssh" product="OpenSSH" version="8.9"/></port>
      <port protocol="tcp" portid="8080"><service name="http" product="nginx" version="1.24"/></port>
    </ports>
  </host>
</nmaprun>`

const nseXML = `<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <hostscript><script id="smb-vuln-ms17-010" output="VULNERABLE: MS17-010"/></hostscript>
  </host>
</nmaprun>`

// recordingRecorder 是状态写穿接缝的假实现，带记录数上限。
type recordingRecorder struct {
	mu      sync.Mutex
	scans   []model.Scan
	logs    []recordedLog
	vulns   []model.Vuln
	records int
}

type recordedLog struct {
	scanID string
	seq    int
	entry  model.LogEntry
}

func (r *recordingRecorder) count() {
	r.records++
	if r.records > maxTestRecords {
		panic("recordingRecorder: 记录数超过测试上限")
	}
}

func (r *recordingRecorder) ScanChanged(s *model.Scan) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.count()
	r.scans = append(r.scans, *s)
}

func (r *recordingRecorder) ScanLogAppended(scanID string, seq int, entry model.LogEntry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.count()
	r.logs = append(r.logs, recordedLog{scanID, seq, entry})
}

func (r *recordingRecorder) VulnChanged(v *model.Vuln) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.count()
	r.vulns = append(r.vulns, *v)
}

func (r *recordingRecorder) snapshot() (int, int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.scans), len(r.logs), len(r.vulns)
}

func waitDone(t *testing.T, run *scanner.Run) model.Scan {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testWaitTimeout)
	defer cancel()
	return run.Wait(ctx)
}

// fullScanEngine 装配一个「nmap + nuclei 都可用」的假引擎。
func fullScanEngine(t *testing.T) (*scanner.Engine, *scannertest.Executor) {
	t.Helper()
	engine, exec := scannertest.NewEngine("nmap", "nuclei")
	exec.Handle("nmap", func(_ context.Context, cmd scanner.Command) scanner.Output {
		args := strings.Join(cmd.Args, " ")
		switch {
		case strings.Contains(args, "-sn"):
			return scanner.Output{Stdout: "Host: 10.0.0.5 (web.lab)\tStatus: Up"}
		case strings.Contains(args, "--script"):
			return scanner.Output{Stdout: nseXML}
		default:
			return scanner.Output{Stdout: portXML}
		}
	})
	exec.Handle("nuclei", scannertest.Static(scanner.Output{
		Stdout: "[CVE-2021-44228] [http] [critical] http://10.0.0.5:8080/",
	}))
	return engine, exec
}

// TestStartRunsStagesThroughSeam 用假工具跑完整阶段：解析、入库、终态都不依赖真实工具。
func TestStartRunsStagesThroughSeam(t *testing.T) {
	engine, exec := fullScanEngine(t)
	rec := &recordingRecorder{}
	engine.SetRecorder(rec)

	run := engine.Start(scanner.Request{Target: "10.0.0.5", Profile: "full_pentest"})
	view := waitDone(t, run)

	if view.Status != "completed_with_warnings" {
		t.Fatalf("status = %q, want completed_with_warnings", view.Status)
	}
	if view.Progress != 100 || view.FinishedAt == "" {
		t.Fatalf("progress = %d finished = %q", view.Progress, view.FinishedAt)
	}
	if len(view.Hosts) != 1 || len(view.Hosts[0].Ports) != 2 {
		t.Fatalf("hosts = %+v, want one host with two ports", view.Hosts)
	}
	if view.Hosts[0].Hostname != "web.lab" {
		t.Fatalf("hostname = %q, want discovery hostname", view.Hosts[0].Hostname)
	}
	if len(view.VulnIDs) != 2 {
		t.Fatalf("vuln ids = %v, want NSE + nuclei findings", view.VulnIDs)
	}
	if len(view.ToolsUsed) != 3 {
		t.Fatalf("tools used = %v", view.ToolsUsed)
	}
	if len(view.SkippedStages) != 2 || view.SkippedStages[0] != "service_enum" || view.SkippedStages[1] != "web_scan" {
		t.Fatalf("skipped = %v, want sorted [service_enum web_scan]", view.SkippedStages)
	}
	// 阶段状态必须落成 done（旧实现改的是循环变量副本，永远停在 running）。
	for _, st := range view.Stages {
		if st.Status != "done" || st.FinishedAt == "" {
			t.Fatalf("stage %s = %+v, want done", st.ID, st)
		}
	}
	// 风险评分：max(8,7)*0.6 + avg(7.5)*0.4 = 7.8
	if view.RiskScore != 7.8 {
		t.Fatalf("risk = %v, want 7.8", view.RiskScore)
	}

	vulns := engine.Vulns()
	if len(vulns) != 2 || vulns[0].ScanID != run.ID || vulns[1].ScanID != run.ID {
		t.Fatalf("vulns = %+v", vulns)
	}
	if vulns[0].ID == vulns[1].ID {
		t.Fatalf("duplicate vuln id %s", vulns[0].ID)
	}

	// 假执行器调用数有界：3 次 nmap（发现/端口/NSE）+ 1 次 nuclei。
	if got := exec.Calls(); got != 4 {
		t.Fatalf("executor calls = %d, want 4", got)
	}
	scans, logs, _ := rec.snapshot()
	if scans == 0 || logs != len(view.Logs) {
		t.Fatalf("records = %d scans / %d logs, want %d log records", scans, logs, len(view.Logs))
	}
	// 日志序号连续且从 0 开始（状态模块按 scanID/序号 写记录）。
	for i, entry := range rec.logs {
		if entry.scanID != run.ID || entry.seq != i {
			t.Fatalf("log[%d] = %+v, want seq %d", i, entry, i)
		}
	}
}

// TestStartWithoutToolsFails 断言工具全缺时扫描快速失败，且不执行任何命令。
func TestStartWithoutToolsFails(t *testing.T) {
	engine, exec := scannertest.NewEngine()
	run := engine.Start(scanner.Request{Target: "127.0.0.1", Profile: "quick_recon"})
	view := waitDone(t, run)

	if view.Status != "failed" {
		t.Fatalf("status = %q, want failed", view.Status)
	}
	if len(view.ToolsUsed) != 0 || len(view.SkippedStages) != 2 {
		t.Fatalf("tools = %v skipped = %v", view.ToolsUsed, view.SkippedStages)
	}
	if view.Warnings == 0 {
		t.Fatal("warnings = 0, want tool-missing warnings")
	}
	if got := exec.Calls(); got != 0 {
		t.Fatalf("executor calls = %d, want 0 (missing tools must not exec)", got)
	}
}

// TestStopCancelsRunningTool 断言 Stop 会取消工具 ctx，扫描停在阶段边界。
func TestStopCancelsRunningTool(t *testing.T) {
	engine, exec := scannertest.NewEngine("nmap")
	started := make(chan struct{})
	var once sync.Once
	exec.Handle("nmap", func(ctx context.Context, _ scanner.Command) scanner.Output {
		once.Do(func() { close(started) })
		<-ctx.Done()
		return scanner.Output{ExitCode: -4, Err: ctx.Err()}
	})

	run := engine.Start(scanner.Request{Target: "10.0.0.5", Profile: "quick_recon"})
	select {
	case <-started:
	case <-time.After(testWaitTimeout):
		t.Fatal("fake executor never started")
	}
	if !engine.Stop(run.ID) {
		t.Fatal("Stop returned false for a running scan")
	}
	start := time.Now()
	view := waitDone(t, run)
	if view.Status != "stopped" {
		t.Fatalf("status = %q, want stopped", view.Status)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("stop took %v, want prompt cancellation", elapsed)
	}
}

// TestShutdownStopsRunningScans 断言关闭时扫描停在阶段边界并写出 stopped。
func TestShutdownStopsRunningScans(t *testing.T) {
	engine, exec := scannertest.NewEngine("nmap")
	started := make(chan struct{})
	var once sync.Once
	exec.Handle("nmap", func(ctx context.Context, _ scanner.Command) scanner.Output {
		once.Do(func() { close(started) })
		<-ctx.Done()
		return scanner.Output{ExitCode: -4, Err: ctx.Err()}
	})
	run := engine.Start(scanner.Request{Target: "10.0.0.5", Profile: "quick_recon"})
	select {
	case <-started:
	case <-time.After(testWaitTimeout):
		t.Fatal("fake executor never started")
	}

	ctx, cancel := context.WithTimeout(context.Background(), testWaitTimeout)
	defer cancel()
	engine.Shutdown(ctx)

	select {
	case <-run.Done():
	case <-time.After(testWaitTimeout):
		t.Fatal("scan did not stop after Shutdown")
	}
	view, _ := engine.Snapshot(run.ID)
	if view.Status != "stopped" {
		t.Fatalf("status = %q, want stopped", view.Status)
	}
}

// TestSnapshotIsValueCopy 断言外部拿到的视图不能改到引擎状态。
func TestSnapshotIsValueCopy(t *testing.T) {
	engine, _ := fullScanEngine(t)
	run := engine.Start(scanner.Request{Target: "10.0.0.5", Profile: "full_pentest"})
	view := waitDone(t, run)

	view.Logs[0].Message = "mutated"
	view.Hosts[0].IP = "0.0.0.0"
	view.Hosts[0].Ports[0].Port = 1
	view.VulnIDs[0] = "v-forged"

	again, ok := engine.Snapshot(run.ID)
	if !ok {
		t.Fatal("scan missing")
	}
	if again.Logs[0].Message == "mutated" || again.Hosts[0].IP == "0.0.0.0" ||
		again.Hosts[0].Ports[0].Port == 1 || again.VulnIDs[0] == "v-forged" {
		t.Fatalf("engine state was mutated through snapshot: %+v", again)
	}
}

// TestConcurrentSnapshotsWhileRunning 让快照与扫描并发跑，配合 -race 断言无竞争。
func TestConcurrentSnapshotsWhileRunning(t *testing.T) {
	engine, exec := scannertest.NewEngine("nmap")
	exec.Handle("nmap", func(ctx context.Context, cmd scanner.Command) scanner.Output {
		select {
		case <-ctx.Done():
			return scanner.Output{ExitCode: -4, Err: ctx.Err()}
		case <-time.After(time.Millisecond):
		}
		if strings.Contains(strings.Join(cmd.Args, " "), "-sn") {
			return scanner.Output{Stdout: "Host: 10.0.0.5 (web.lab)\tStatus: Up"}
		}
		return scanner.Output{Stdout: portXML}
	})

	const scans = 4
	runs := make([]*scanner.Run, scans)
	for i := range runs {
		runs[i] = engine.Start(scanner.Request{Target: "10.0.0.5", Profile: "quick_recon"})
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			for _, run := range runs {
				if view, ok := engine.Snapshot(run.ID); ok {
					_ = len(view.Logs) + len(view.Hosts)
				}
			}
		}
	}()
	for _, run := range runs {
		waitDone(t, run)
	}
	<-done
}

// TestConcurrentScansAllocateUniqueIDs 断言并发扫描的漏洞 ID 不重复（旧实现无锁自增）。
func TestConcurrentScansAllocateUniqueIDs(t *testing.T) {
	engine, _ := fullScanEngine(t)
	const scans = 8
	var wg sync.WaitGroup
	for i := 0; i < scans; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			run := engine.Start(scanner.Request{Target: "10.0.0.5", Profile: "full_pentest"})
			waitDone(t, run)
		}()
	}
	wg.Wait()

	vulns := engine.Vulns()
	if len(vulns) != scans*2 {
		t.Fatalf("vulns = %d, want %d", len(vulns), scans*2)
	}
	seen := map[string]bool{}
	for _, v := range vulns {
		if seen[v.ID] {
			t.Fatalf("duplicate vuln id %s", v.ID)
		}
		seen[v.ID] = true
	}
}

// TestStartKeepsLoadedIDSpace 断言装载后的新扫描不会复用已有 ID。
func TestStartKeepsLoadedIDSpace(t *testing.T) {
	engine, _ := scannertest.NewEngine()
	engine.SetScans(map[string]*model.Scan{
		"0000000a": {ID: "0000000a", Status: "completed"},
	})
	engine.SetVulns(map[string]*model.Vuln{
		"v-00000014": {ID: "v-00000014"},
	})

	run := engine.Start(scanner.Request{Target: "127.0.0.1", Profile: "quick_recon"})
	waitDone(t, run)
	n, err := strconv.ParseInt(run.ID, 16, 64)
	if err != nil {
		t.Fatalf("scan id %q: %v", run.ID, err)
	}
	if n <= 0x14 {
		t.Fatalf("scan id %q reused loaded ID space", run.ID)
	}
	if _, ok := engine.Snapshot("0000000a"); !ok {
		t.Fatal("loaded scan disappeared")
	}
}

// TestMarkInterruptedOwnsRestartPolicy 断言「重启中断」策略在引擎里且会写记录。
func TestMarkInterruptedOwnsRestartPolicy(t *testing.T) {
	engine, _ := scannertest.NewEngine()
	rec := &recordingRecorder{}
	engine.SetRecorder(rec)
	engine.SetScans(map[string]*model.Scan{
		"00000001": {ID: "00000001", Status: "running"},
		"00000002": {ID: "00000002", Status: "completed"},
	})

	if n := engine.MarkInterrupted(); n != 1 {
		t.Fatalf("mark interrupted = %d, want 1", n)
	}
	view, _ := engine.Snapshot("00000001")
	if view.Status != "interrupted" || view.FinishedAt == "" {
		t.Fatalf("scan = %+v, want interrupted with finished_at", view)
	}
	if view, _ := engine.Snapshot("00000002"); view.Status != "completed" {
		t.Fatalf("completed scan changed to %q", view.Status)
	}
	if scans, _, _ := rec.snapshot(); scans != 1 {
		t.Fatalf("recorded scan changes = %d, want 1", scans)
	}
}

// TestVulnStatusMachine 断言状态机与漏洞记录同居引擎。
func TestVulnStatusMachine(t *testing.T) {
	engine, _ := scannertest.NewEngine()
	engine.AddVuln(&model.Vuln{ID: "v-00000001", Name: "XSS", Status: "detected"})

	v, err := engine.SetVulnStatus("v-00000001", "confirmed")
	if err != nil || v.Status != "confirmed" {
		t.Fatalf("SetVulnStatus = %+v, %v", v, err)
	}
	if _, err := engine.SetVulnStatus("v-00000001", "bogus"); err != scanner.ErrBadVulnStatus {
		t.Fatalf("bad status err = %v", err)
	}
	if _, err := engine.SetVulnStatus("v-missing", "confirmed"); err != scanner.ErrNoVuln {
		t.Fatalf("missing vuln err = %v", err)
	}
	// 拿到的漏洞是值拷贝，改它不影响引擎。
	v.Status = "detected"
	stored, _ := engine.Vuln("v-00000001")
	if stored.Status != "confirmed" {
		t.Fatalf("stored status = %q, want confirmed", stored.Status)
	}
}
