package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"linksec/goserver/internal/model"
	"linksec/goserver/internal/scanner"
	"linksec/goserver/internal/scanner/scannertest"
)

// scanTestTimeout 是集成测试的硬上限：假执行器是毫秒级的，
// 超过这个时间说明编排卡住了，测试失败而不是挂住机器。
const scanTestTimeout = 5 * time.Second

const scanTestPortXML = `<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22"><service name="ssh" product="OpenSSH" version="8.9"/></port>
      <port protocol="tcp" portid="8080"><service name="http" product="nginx" version="1.24"/></port>
    </ports>
  </host>
</nmaprun>`

const scanTestNSEXML = `<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <hostscript><script id="smb-vuln-ms17-010" output="VULNERABLE: MS17-010"/></hostscript>
  </host>
</nmaprun>`

// newScanTestServer 用假执行器装配整套 HTTP 服务：
// POST /api/scans 会走完 引擎 → 阶段 → 执行接缝 → 解析 → 漏洞登记 → 状态记录，
// 但不会启动任何真实工具。
func newScanTestServer(t *testing.T) (*Server, *scannertest.Executor, *recordingBackend) {
	t.Helper()
	exec := scannertest.NewExecutor(scannertest.DefaultMaxCalls)
	exec.Handle("nmap", func(_ context.Context, cmd scanner.Command) scanner.Output {
		args := strings.Join(cmd.Args, " ")
		switch {
		case strings.Contains(args, "-sn"):
			return scanner.Output{Stdout: "Host: 10.0.0.5 (web.lab)\tStatus: Up"}
		case strings.Contains(args, "--script"):
			return scanner.Output{Stdout: scanTestNSEXML}
		default:
			return scanner.Output{Stdout: scanTestPortXML}
		}
	})
	exec.Handle("nuclei", scannertest.Static(scanner.Output{
		Stdout: "[CVE-2021-44228] [http] [critical] http://10.0.0.5:8080/",
	}))
	engine := scannertest.NewEngineWith([]string{"nmap", "nuclei"}, exec)

	backend := newRecordingBackend()
	s, err := newPersistenceServerWithEngine(t, backend, engine)
	if err != nil {
		t.Fatal(err)
	}
	setGovernanceSettings(t, s, map[string]any{"auth_enabled": false})
	return s, exec, backend
}

// waitScanFinished 轮询扫描直到终态（有上限）。
func waitScanFinished(t *testing.T, s *Server, scanID string) model.Scan {
	t.Helper()
	deadline := time.Now().Add(scanTestTimeout)
	for time.Now().Before(deadline) {
		view, ok := s.engine.Snapshot(scanID)
		if !ok {
			t.Fatalf("scan %s disappeared", scanID)
		}
		if view.Status != "running" && view.Status != "pending" {
			return view
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("scan %s still running after %v", scanID, scanTestTimeout)
	return model.Scan{}
}

// TestScanRunThroughInjectedExecutor 断言 POST /api/scans 的完整链路
// 由假执行器驱动：主机、端口、漏洞、终态、记录写入都对，且没有真实进程。
func TestScanRunThroughInjectedExecutor(t *testing.T) {
	s, exec, backend := newScanTestServer(t)
	h := s.Handler()

	w := callJSON(t, h, http.MethodPost, "/api/scans", "",
		map[string]any{"target": "10.0.0.5", "profile": "full_pentest"}, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create scan = %d %s", w.Code, w.Body.String())
	}
	var created struct {
		ScanID string `json:"scan_id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ScanID == "" || created.Status != "started" {
		t.Fatalf("create scan response = %+v", created)
	}

	waitScanFinished(t, s, created.ScanID)

	// GET /api/scans/{sid}：JSON 契约不变，主机/端口/漏洞都来自 fixture。
	w = callJSON(t, h, http.MethodGet, "/api/scans/"+created.ScanID, "", nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("get scan = %d %s", w.Code, w.Body.String())
	}
	var scan struct {
		Status string `json:"status"`
		Hosts  []struct {
			IP    string `json:"ip"`
			Ports []struct {
				Port    int    `json:"port"`
				Service string `json:"service"`
			} `json:"ports"`
		} `json:"hosts"`
		VulnIDs    []string `json:"vuln_ids"`
		ToolsUsed  []string `json:"tools_used"`
		Logs       []any    `json:"logs"`
		RiskScore  float64  `json:"risk_score"`
		Progress   int      `json:"progress"`
		Warnings   int      `json:"warnings"`
		FinishedAt string   `json:"finished_at"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &scan); err != nil {
		t.Fatal(err)
	}
	if scan.Status != "completed_with_warnings" || scan.Progress != 100 || scan.FinishedAt == "" {
		t.Fatalf("scan = %+v", scan)
	}
	if len(scan.Hosts) != 1 || len(scan.Hosts[0].Ports) != 2 {
		t.Fatalf("hosts = %+v", scan.Hosts)
	}
	if scan.Hosts[0].Ports[1].Port != 8080 || scan.Hosts[0].Ports[1].Service != "http" {
		t.Fatalf("ports = %+v", scan.Hosts[0].Ports)
	}
	if len(scan.VulnIDs) != 2 || len(scan.ToolsUsed) != 3 {
		t.Fatalf("vulns = %v tools = %v", scan.VulnIDs, scan.ToolsUsed)
	}
	if len(scan.Logs) == 0 || scan.Warnings == 0 {
		t.Fatalf("logs = %d warnings = %d", len(scan.Logs), scan.Warnings)
	}
	if scan.RiskScore != 7.8 {
		t.Fatalf("risk = %v, want 7.8", scan.RiskScore)
	}

	// 漏洞列表与状态机（POST /api/vulnerabilities/{vid}/status）。
	w = callJSON(t, h, http.MethodGet, "/api/vulnerabilities", "", nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("list vulns = %d %s", w.Code, w.Body.String())
	}
	var vulns struct {
		Data []struct {
			ID     string `json:"id"`
			ScanID string `json:"scan_id"`
			Status string `json:"status"`
		} `json:"data"`
		Total int `json:"total"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &vulns); err != nil {
		t.Fatal(err)
	}
	if vulns.Total != 2 || len(vulns.Data) != 2 {
		t.Fatalf("vulns = %+v", vulns)
	}
	w = callJSON(t, h, http.MethodPost, "/api/vulnerabilities/"+vulns.Data[0].ID+"/status", "",
		map[string]any{"status": "confirmed"}, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("vuln status = %d %s", w.Code, w.Body.String())
	}
	w = callJSON(t, h, http.MethodPost, "/api/vulnerabilities/"+vulns.Data[0].ID+"/status", "",
		map[string]any{"status": "bogus"}, nil)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bogus vuln status = %d %s", w.Code, w.Body.String())
	}

	// 工具巡检走扫描引擎的同一探针：路径/版本来自假工具，不执行进程。
	callsBefore := exec.Calls()
	w = callJSON(t, h, http.MethodGet, "/api/tools/status", "", nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("tools status = %d %s", w.Code, w.Body.String())
	}
	var tools struct {
		Tools []struct {
			Name      string `json:"name"`
			Available bool   `json:"available"`
			Path      string `json:"path"`
			Version   string `json:"version"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &tools); err != nil {
		t.Fatal(err)
	}
	var nmapOK bool
	for _, tool := range tools.Tools {
		if tool.Name == "nmap" {
			nmapOK = tool.Available && tool.Path == "/usr/bin/nmap" && tool.Version == "test-nmap"
		}
	}
	if !nmapOK {
		t.Fatalf("nmap status = %+v", tools.Tools)
	}
	if exec.Calls() != callsBefore {
		t.Fatalf("tools status executed %d commands, want 0", exec.Calls()-callsBefore)
	}

	// 扫描完成后自动构建攻击链（仍在同一 goroutine 链路里）。
	deadline := time.Now().Add(scanTestTimeout)
	for s.cols.chains.Len() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if s.cols.chains.Len() == 0 {
		t.Fatal("auto chain was not built")
	}

	// 记录写入：扫描元数据一条，日志逐条（不重写整份日志）。
	if err := s.state.Flush(); err != nil {
		t.Fatal(err)
	}
	var scans, logs int
	for _, write := range backend.writeList() {
		switch {
		case write == "put scans/"+created.ScanID:
			scans++
		case strings.HasPrefix(write, "put scan_logs/"+created.ScanID+"/"):
			logs++
		}
	}
	if scans == 0 || logs != len(scan.Logs) {
		t.Fatalf("writes = scans:%d logs:%d, want %d log records", scans, logs, len(scan.Logs))
	}

	// 未知扫描停止 → 404。
	w = callJSON(t, h, http.MethodPost, "/api/scans/deadbeef/stop", "", nil, nil)
	if w.Code != http.StatusNotFound {
		t.Fatalf("stop unknown scan = %d", w.Code)
	}
}

// TestStopScanThroughHTTP 断言中止正在执行的工具会取消其 ctx。
func TestStopScanThroughHTTP(t *testing.T) {
	exec := scannertest.NewExecutor(scannertest.DefaultMaxCalls)
	started := make(chan struct{})
	exec.Handle("nmap", func(ctx context.Context, _ scanner.Command) scanner.Output {
		select {
		case <-started:
		default:
			close(started)
		}
		<-ctx.Done()
		return scanner.Output{ExitCode: -4, Err: ctx.Err()}
	})
	engine := scannertest.NewEngineWith([]string{"nmap"}, exec)

	backend := newRecordingBackend()
	s, err := newPersistenceServerWithEngine(t, backend, engine)
	if err != nil {
		t.Fatal(err)
	}
	setGovernanceSettings(t, s, map[string]any{"auth_enabled": false})
	h := s.Handler()

	w := callJSON(t, h, http.MethodPost, "/api/scans", "",
		map[string]any{"target": "10.0.0.5", "profile": "quick_recon"}, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create scan = %d %s", w.Code, w.Body.String())
	}
	var created struct {
		ScanID string `json:"scan_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(scanTestTimeout):
		t.Fatal("fake nmap never started")
	}

	w = callJSON(t, h, http.MethodPost, "/api/scans/"+created.ScanID+"/stop", "", nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("stop scan = %d %s", w.Code, w.Body.String())
	}
	if status := waitScanFinished(t, s, created.ScanID).Status; status != "stopped" {
		t.Fatalf("status = %q, want stopped", status)
	}
}
