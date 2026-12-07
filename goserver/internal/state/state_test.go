package state_test

import (
	"encoding/json"
	"fmt"
	"sync"
	"testing"

	"linksec/goserver/internal/state"
)

// maxTestRecords 是测试后端的安全阀：测试只写少量记录，超过即失败，
// 防止错误的重构把测试变成无界循环或大内存快照。
const maxTestRecords = 128

type memBackend struct {
	mu      sync.Mutex
	records map[string]map[string]json.RawMessage
	writes  []string
	failPut bool
}

func newMemBackend() *memBackend {
	return &memBackend{records: map[string]map[string]json.RawMessage{}}
}

func (m *memBackend) Units() ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.records))
	for unit := range m.records {
		out = append(out, unit)
	}
	return out, nil
}

func (m *memBackend) All(unit string) (map[string]json.RawMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]json.RawMessage{}
	for k, v := range m.records[unit] {
		out[k] = append(json.RawMessage(nil), v...)
	}
	return out, nil
}

func (m *memBackend) Put(unit, key string, blob json.RawMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failPut {
		return fmt.Errorf("injected put failure")
	}
	total := 0
	for _, entries := range m.records {
		total += len(entries)
	}
	if total >= maxTestRecords {
		return fmt.Errorf("test backend record cap %d exceeded", maxTestRecords)
	}
	if m.records[unit] == nil {
		m.records[unit] = map[string]json.RawMessage{}
	}
	m.records[unit][key] = append(json.RawMessage(nil), blob...)
	m.writes = append(m.writes, "put "+unit+"/"+key)
	return nil
}

func (m *memBackend) Delete(unit, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if entries := m.records[unit]; entries != nil {
		delete(entries, key)
	}
	m.writes = append(m.writes, "del "+unit+"/"+key)
	return nil
}

func (m *memBackend) Close() error { return nil }

func (m *memBackend) resetWrites() {
	m.mu.Lock()
	m.writes = nil
	m.mu.Unlock()
}

func (m *memBackend) writeList() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.writes))
	copy(out, m.writes)
	return out
}

func TestFlushWritesOnlyDirtyRecords(t *testing.T) {
	backend := newMemBackend()
	st, err := state.Open(backend)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	u := st.Unit("knowledge")
	for i := 0; i < 8; i++ {
		u.Put(fmt.Sprintf("k%d", i), map[string]any{"id": i})
	}
	if got := st.Pending(); got != 8 {
		t.Fatalf("pending = %d, want 8", got)
	}
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	if got := len(backend.writeList()); got != 8 {
		t.Fatalf("initial writes = %d, want 8", got)
	}

	backend.resetWrites()
	u.Put("k3", map[string]any{"id": 33})
	if got := st.Pending(); got != 1 {
		t.Fatalf("pending after one update = %d, want 1", got)
	}
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	writes := backend.writeList()
	if len(writes) != 1 || writes[0] != "put knowledge/k3" {
		t.Fatalf("writes after one update = %v, want [put knowledge/k3]", writes)
	}

	backend.resetWrites()
	if !u.Delete("k4") {
		t.Fatal("delete k4 returned false")
	}
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	writes = backend.writeList()
	if len(writes) != 1 || writes[0] != "del knowledge/k4" {
		t.Fatalf("writes after delete = %v, want [del knowledge/k4]", writes)
	}
	if u.Len() != 7 {
		t.Fatalf("unit len = %d, want 7", u.Len())
	}
}

func TestScanLogRecordsAreAppendedIndependently(t *testing.T) {
	backend := newMemBackend()
	st, err := state.Open(backend)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	logs := st.Unit("scan_logs")
	logs.Put("scan-1/00000000", map[string]any{"ts": "t1", "message": "one"})
	logs.Put("scan-1/00000001", map[string]any{"ts": "t2", "message": "two"})
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	if got := len(backend.writeList()); got != 2 {
		t.Fatalf("initial log writes = %d, want 2", got)
	}

	backend.resetWrites()
	logs.Put("scan-1/00000002", map[string]any{"ts": "t3", "message": "three"})
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	writes := backend.writeList()
	if len(writes) != 1 || writes[0] != "put scan_logs/scan-1/00000002" {
		t.Fatalf("append wrote = %v, want only the new log record", writes)
	}

	backend.resetWrites()
	st.Unit("knowledge").Put("k1", map[string]any{"id": "k1"})
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	writes = backend.writeList()
	if len(writes) != 1 || writes[0] != "put knowledge/k1" {
		t.Fatalf("unrelated write touched logs: %v", writes)
	}
}

func TestOpenReloadsRecordsAndDeletePersists(t *testing.T) {
	backend := newMemBackend()
	st, err := state.Open(backend)
	if err != nil {
		t.Fatal(err)
	}
	st.Unit("knowledge").Put("keep", map[string]any{"id": "keep"})
	st.Unit("knowledge").Put("drop", map[string]any{"id": "drop"})
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	st2, err := state.Open(backend)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	var got map[string]any
	if !st2.Unit("knowledge").Get("keep", &got) || got["id"] != "keep" {
		t.Fatalf("reloaded keep = %v", got)
	}
	if !st2.Unit("knowledge").Delete("drop") {
		t.Fatal("delete drop returned false")
	}
	if err := st2.Flush(); err != nil {
		t.Fatal(err)
	}

	st3, err := state.Open(backend)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st3.Close() })
	if _, ok := st3.Unit("knowledge").GetRaw("drop"); ok {
		t.Fatal("deleted record resurrected after reload")
	}
	if _, ok := st3.Unit("knowledge").GetRaw("keep"); !ok {
		t.Fatal("surviving record missing after reload")
	}
}

func TestFlushFailureKeepsRecordDirty(t *testing.T) {
	backend := newMemBackend()
	st, err := state.Open(backend)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	st.Unit("knowledge").Put("k1", map[string]any{"id": "k1"})
	backend.mu.Lock()
	backend.failPut = true
	backend.mu.Unlock()
	if err := st.Flush(); err == nil {
		t.Fatal("expected injected flush error")
	}
	if got := st.Pending(); got != 1 {
		t.Fatalf("pending after failed flush = %d, want 1", got)
	}
	backend.mu.Lock()
	backend.failPut = false
	backend.mu.Unlock()
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	_, ok := backend.records["knowledge"]["k1"]
	backend.mu.Unlock()
	if !ok {
		t.Fatal("record not written after retry")
	}
}
