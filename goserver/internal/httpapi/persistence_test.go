package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"linksec/goserver/internal/config"
	"linksec/goserver/internal/model"
	"linksec/goserver/internal/scanner"
	"linksec/goserver/internal/scanner/scannertest"
)

// maxTestRecords 是测试后端的安全阀：本文件的测试只产生个位数记录，
// 超过上限说明出现了写放大或失控循环。
const maxTestRecords = 256

type recordingBackend struct {
	mu      sync.Mutex
	records map[string]map[string]json.RawMessage
	writes  []string
}

func newRecordingBackend() *recordingBackend {
	return &recordingBackend{records: map[string]map[string]json.RawMessage{}}
}

func (b *recordingBackend) Units() ([]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, 0, len(b.records))
	for unit := range b.records {
		out = append(out, unit)
	}
	return out, nil
}

func (b *recordingBackend) All(unit string) (map[string]json.RawMessage, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := map[string]json.RawMessage{}
	for k, v := range b.records[unit] {
		out[k] = append(json.RawMessage(nil), v...)
	}
	return out, nil
}

func (b *recordingBackend) Put(unit, key string, blob json.RawMessage) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	total := 0
	for _, entries := range b.records {
		total += len(entries)
	}
	if total >= maxTestRecords {
		return fmt.Errorf("test backend record cap %d exceeded", maxTestRecords)
	}
	if b.records[unit] == nil {
		b.records[unit] = map[string]json.RawMessage{}
	}
	b.records[unit][key] = append(json.RawMessage(nil), blob...)
	b.writes = append(b.writes, "put "+unit+"/"+key)
	return nil
}

func (b *recordingBackend) Delete(unit, key string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if entries := b.records[unit]; entries != nil {
		delete(entries, key)
	}
	b.writes = append(b.writes, "del "+unit+"/"+key)
	return nil
}

func (b *recordingBackend) Close() error { return nil }

func (b *recordingBackend) resetWrites() {
	b.mu.Lock()
	b.writes = nil
	b.mu.Unlock()
}

func (b *recordingBackend) writeList() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, len(b.writes))
	copy(out, b.writes)
	return out
}

func persistenceConfig(t *testing.T) *config.Config {
	t.Helper()
	t.Setenv("LINKSEC_MCP_CONFIG", filepath.Join(t.TempDir(), "no-such-mcp.json"))
	t.Setenv("LINKSEC_SECRET", "persistence-test-secret")
	t.Setenv("LINKSEC_INTERNAL_TOKEN", "")
	// 测试不连外部存储：环境里的 Postgres DSN / 数据库路径不能影响内存后端断言。
	t.Setenv("LINKSEC_PG_DSN", "")
	t.Setenv("LINKSEC_DB", "")
	t.Setenv("LINKSEC_GO_ADDR", "")
	// 测试绝不调用真实 LLM：环境里有 Key 也不能让 AI 相关路径联网。
	t.Setenv("LLM_API_KEY", "")
	t.Setenv("LLM_BASE_URL", "")
	t.Setenv("LLM_PROVIDER", "")
	cfg := config.FromEnv()
	cfg.FlushMS = 0 // 测试显式调用 Flush，不跑后台定时器
	return cfg
}

// newPersistenceServer 用记录级假后端 + 假扫描引擎装配服务器：
// 扫描不会启动任何真实工具，测试只关心「写了哪几条记录」。
func newPersistenceServer(t *testing.T) (*Server, *recordingBackend) {
	t.Helper()
	backend := newRecordingBackend()
	s, err := newPersistenceServerWithBackend(t, backend)
	if err != nil {
		t.Fatal(err)
	}
	return s, backend
}

// newPersistenceServerWithBackend 用已有后端装配（重启装载测试用）。
// 假执行器没有注册任何处理函数，扫描阶段只会记录「工具缺失」。
func newPersistenceServerWithBackend(t *testing.T, backend *recordingBackend) (*Server, error) {
	t.Helper()
	engine, _ := scannertest.NewEngine()
	return newPersistenceServerWithEngine(t, backend, engine)
}

// newPersistenceServerWithEngine 用指定扫描引擎装配服务器（集成测试注入假工具）。
func newPersistenceServerWithEngine(t *testing.T, backend *recordingBackend, engine *scanner.Engine) (*Server, error) {
	t.Helper()
	s, err := NewWithBackend(persistenceConfig(t), backend, WithEngine(engine))
	if err != nil {
		return nil, err
	}
	t.Cleanup(s.Close)
	// 装载时写入的默认设置/密钥/模板先落盘，后续断言只看测试动作。
	if err := s.state.Flush(); err != nil {
		return nil, err
	}
	backend.resetWrites()
	return s, nil
}

// TestRequestFlushWritesOnlyChangedRecords 断言一次「新增知识」只写
// 知识记录与审计记录，不会重写扫描、用户、设置等无关单元。
func TestRequestFlushWritesOnlyChangedRecords(t *testing.T) {
	s, backend := newPersistenceServer(t)
	setGovernanceSettings(t, s, map[string]any{"auth_enabled": false})
	h := s.Handler()

	w := callJSON(t, h, http.MethodPost, "/api/knowledge", "",
		map[string]any{"title": "记录粒度测试"}, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create knowledge = %d %s", w.Code, w.Body.String())
	}

	writes := backend.writeList()
	var knowledge, audit int
	for _, write := range writes {
		switch {
		case strings.HasPrefix(write, "put knowledge/"):
			knowledge++
		case strings.HasPrefix(write, "put audit/"):
			audit++
		default:
			t.Errorf("unexpected write %q", write)
		}
	}
	if knowledge != 1 || audit != 1 || len(writes) != 2 {
		t.Fatalf("writes = %v, want one knowledge + one audit record", writes)
	}
}

// TestScanMetadataAndLogsAreSeparateRecords 断言扫描元数据与日志各写一条记录，
// 且改一条知识不会触碰扫描日志。
func TestScanMetadataAndLogsAreSeparateRecords(t *testing.T) {
	s, backend := newPersistenceServer(t)
	run := s.engine.Start(scanner.Request{Target: "127.0.0.1", Profile: "quick_recon"})
	scan := run.Wait(context.Background())
	if err := s.state.Flush(); err != nil {
		t.Fatal(err)
	}

	writes := backend.writeList()
	if len(writes) < 2 {
		t.Fatalf("scan create writes = %v, want scans + scan_logs records", writes)
	}
	var scans, logs int
	for _, write := range writes {
		switch {
		case write == "put scans/"+run.ID:
			scans++
		case strings.HasPrefix(write, "put scan_logs/"+run.ID+"/"):
			logs++
		default:
			t.Errorf("unexpected write %q", write)
		}
	}
	if len(scan.Logs) == 0 {
		t.Fatal("scan logs = empty, want entries")
	}
	if logs != len(scan.Logs) {
		t.Fatalf("writes = %v, want exactly %d log records", writes, len(scan.Logs))
	}
	if scans < 1 {
		t.Fatalf("writes = %v, want a scan metadata record", writes)
	}

	var stored map[string]any
	if !s.scans.Get(run.ID, &stored) {
		t.Fatal("scan record missing")
	}
	if stored["logs"] != nil {
		t.Fatalf("scan record still embeds logs: %v", stored["logs"])
	}
	if s.scanLogs.Len() != len(scan.Logs) {
		t.Fatalf("scan log records = %d, want %d", s.scanLogs.Len(), len(scan.Logs))
	}

	backend.resetWrites()
	if _, err := s.cols.knowledge.Create(map[string]any{"title": "无关知识"}); err != nil {
		t.Fatal(err)
	}
	if err := s.state.Flush(); err != nil {
		t.Fatal(err)
	}
	// 记录模块自动记审计：一次创建只写「知识 + 审计」两条，绝不触碰扫描记录。
	writes = backend.writeList()
	var knowledge, audit int
	for _, write := range writes {
		switch {
		case strings.HasPrefix(write, "put knowledge/"):
			knowledge++
		case strings.HasPrefix(write, "put audit/"):
			audit++
		default:
			t.Fatalf("unrelated write touched scan records: %v", writes)
		}
	}
	if knowledge != 1 || audit != 1 || len(writes) != 2 {
		t.Fatalf("writes = %v, want one knowledge + one audit record", writes)
	}
}

// TestServerReloadsSeparatedScanLogs 断言关闭重开后，扫描元数据与独立日志
// 会重新合并成同一个扫描视图。
func TestServerReloadsSeparatedScanLogs(t *testing.T) {
	s, backend := newPersistenceServer(t)
	run := s.engine.Start(scanner.Request{Target: "127.0.0.1", Profile: "quick_recon"})
	run.Wait(context.Background())
	if err := s.state.Flush(); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s2, err := newPersistenceServerWithBackend(t, backend)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s2.Close)
	sc, ok := s2.engine.Snapshot(run.ID)
	if !ok {
		t.Fatalf("scan %s missing after reload", run.ID)
	}
	if len(sc.Logs) == 0 {
		t.Fatal("scan logs missing after reload")
	}
	if sc.Target != "127.0.0.1" {
		t.Fatalf("scan target = %q, want 127.0.0.1", sc.Target)
	}
}

// TestServerReloadsLegacyEmbeddedLogs 断言旧库「日志内嵌在扫描记录里」
// 的格式在装载时被搬到独立 scan_logs 记录。
func TestServerReloadsLegacyEmbeddedLogs(t *testing.T) {
	backend := newRecordingBackend()
	legacy := map[string]any{
		"id": "legacy-1", "target": "10.0.0.1", "profile": "quick_recon",
		"status": "completed", "logs": []model.LogEntry{{TS: "t1", Level: "info", Message: "old"}},
	}
	blob, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.Put("scans", "legacy-1", blob); err != nil {
		t.Fatal(err)
	}

	s, err := newPersistenceServerWithBackend(t, backend)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if err := s.state.Flush(); err != nil {
		t.Fatal(err)
	}
	sc, ok := s.engine.Snapshot("legacy-1")
	if !ok || len(sc.Logs) != 1 || sc.Logs[0].Message != "old" {
		t.Fatalf("legacy scan = %v, want one embedded log", sc)
	}
	if _, ok := s.scanLogs.GetRaw("legacy-1/00000000"); !ok {
		t.Fatal("legacy logs not moved to per-entry scan_logs records")
	}
	// 旧扫描记录里的日志副本保留到下一次 ScanChanged；这里只验证新记录已建立。
	var stored map[string]any
	if !s.scans.Get("legacy-1", &stored) {
		t.Fatal("legacy scan metadata missing")
	}
	if stored["target"] != "10.0.0.1" {
		t.Fatalf("legacy scan target = %v", stored["target"])
	}
}
