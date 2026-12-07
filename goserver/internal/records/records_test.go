package records_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"testing"

	"linksec/goserver/internal/records"
	"linksec/goserver/internal/state"
)

// maxTestRecords 是测试后端的资源阀门：记录模块的测试只写个位数记录，
// 超过上限说明出现了写放大或失控循环。
const maxTestRecords = 64

// memBackend 是记录模块测试用的内存持久化接缝。它只记录「写了哪几条」，
// 让测试可以断言脏标记的粒度，不需要打开 SQLite。
type memBackend struct {
	mu      sync.Mutex
	records map[string]map[string]json.RawMessage
	writes  []string
}

func newMemBackend() *memBackend {
	return &memBackend{records: map[string]map[string]json.RawMessage{}}
}

func (b *memBackend) Units() ([]string, error) { return nil, nil }

func (b *memBackend) All(string) (map[string]json.RawMessage, error) {
	return map[string]json.RawMessage{}, nil
}

func (b *memBackend) Put(unit, key string, blob json.RawMessage) error {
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

func (b *memBackend) Delete(unit, key string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if entries := b.records[unit]; entries != nil {
		delete(entries, key)
	}
	b.writes = append(b.writes, "del "+unit+"/"+key)
	return nil
}

func (b *memBackend) Close() error { return nil }

func (b *memBackend) writeList() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, len(b.writes))
	copy(out, b.writes)
	return out
}

type fixture struct {
	col    *records.Collection
	store  *state.Store
	audit  []string
	nextID int
}

// newFixture 装配一条记录集合：固定 ID / 时间戳，写入走内存后端。
func newFixture(t *testing.T, spec records.Spec) *fixture {
	t.Helper()
	f := &fixture{}
	st, err := state.Open(newMemBackend())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	f.store = st
	spec.Unit = st.Unit("items")
	spec.Audit = func(event, detail string) { f.audit = append(f.audit, event+"｜"+detail) }
	spec.ID = func() string {
		f.nextID++
		return fmt.Sprintf("id%02d", f.nextID)
	}
	spec.Now = func() string { return "2026-12-06T10:00:00" }
	f.col = records.New(spec)
	return f
}

func TestCreateAssignsIdentityDefaultsAndAudit(t *testing.T) {
	f := newFixture(t, records.Spec{
		Noun:     "知识",
		Events:   records.Events{Create: "knowledge_create"},
		OnCreate: func(r records.Record) error { r["title"] = "默认标题"; return nil },
		Describe: func(_ string, r records.Record) string { return "新增知识 " + fmt.Sprint(r["title"]) },
	})
	rec, err := f.col.Create(records.Record{"content": "正文", "id": "client-chosen"})
	if err != nil {
		t.Fatal(err)
	}
	if rec["id"] != "id01" {
		t.Fatalf("id = %v, want module-assigned id01", rec["id"])
	}
	if rec["created_at"] != "2026-12-06T10:00:00" || rec["updated_at"] != rec["created_at"] {
		t.Fatalf("timestamps = %v / %v", rec["created_at"], rec["updated_at"])
	}
	if rec["title"] != "默认标题" {
		t.Fatalf("defaults not applied: %v", rec["title"])
	}
	if len(f.audit) != 1 || f.audit[0] != "knowledge_create｜新增知识 默认标题" {
		t.Fatalf("audit = %v", f.audit)
	}

	// 返回值是副本：调用方改它不会污染集合。
	rec["title"] = "被改坏"
	got, err := f.col.Get("id01")
	if err != nil {
		t.Fatal(err)
	}
	if got["title"] != "默认标题" {
		t.Fatalf("stored record mutated through return value: %v", got["title"])
	}
}

func TestCreateWithDomainKeyRejectsDuplicates(t *testing.T) {
	f := newFixture(t, records.Spec{
		Noun: "智能体",
		Key: func(r records.Record) (string, error) {
			id, _ := r["id"].(string)
			if id == "" {
				return "", errors.New("智能体 ID 不能为空")
			}
			return id, nil
		},
	})
	if _, err := f.col.Create(records.Record{"id": "recon", "name": "侦察"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.col.Create(records.Record{"id": "recon", "name": "重复"}); !errors.Is(err, records.ErrConflict) {
		t.Fatalf("duplicate create error = %v, want ErrConflict", err)
	}
	if _, err := f.col.Create(records.Record{"name": "无 ID"}); !errors.Is(err, records.ErrInvalid) {
		t.Fatalf("invalid key error = %v, want ErrInvalid", err)
	}
}

func TestUpdateAppliesFieldPolicyAndTouchesTimestamp(t *testing.T) {
	f := newFixture(t, records.Spec{
		Noun:      "智能体",
		Writable:  []string{"name", "tools"},
		Immutable: []string{"builtin"},
		Events:    records.Events{Update: "agent_update"},
		Describe:  func(_ string, r records.Record) string { return "更新智能体 " + fmt.Sprint(r["id"]) },
	})
	created, err := f.col.Create(records.Record{"name": "旧名", "builtin": true, "tools": []any{"nmap"}})
	if err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprint(created["id"])

	updated, err := f.col.Update(id, records.Record{
		"name": "新名", "tools": []any{"nuclei"},
		"id": "hijack", "created_at": "2000-01-01", "updated_at": "2000-01-01",
		"builtin": false, "model": "gpt",
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated["name"] != "新名" || fmt.Sprint(updated["tools"]) != "[nuclei]" {
		t.Fatalf("writable fields not merged: %v", updated)
	}
	if updated["id"] != id || updated["created_at"] != "2026-12-06T10:00:00" {
		t.Fatalf("reserved fields overwritten: %v", updated)
	}
	if updated["builtin"] != true {
		t.Fatalf("immutable field overwritten: %v", updated["builtin"])
	}
	if _, ok := updated["model"]; ok {
		t.Fatalf("field outside whitelist was written: %v", updated["model"])
	}
	if len(f.audit) != 1 || f.audit[0] != "agent_update｜更新智能体 "+id {
		t.Fatalf("audit = %v", f.audit)
	}
}

func TestUpdateRejectsInvalidRecordWithoutWriting(t *testing.T) {
	f := newFixture(t, records.Spec{
		Validate: func(r records.Record) error {
			if r["name"] == "" {
				return errors.New("名称不能为空")
			}
			return nil
		},
	})
	created, err := f.col.Create(records.Record{"name": "占位"})
	if err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprint(created["id"])
	_, err = f.col.Update(id, records.Record{"name": ""})
	if !errors.Is(err, records.ErrInvalid) || err.Error() != "名称不能为空" {
		t.Fatalf("invalid update error = %v", err)
	}
	got, err := f.col.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	if got["name"] != "占位" {
		t.Fatalf("invalid update was written: %v", got["name"])
	}
}

func TestMutateIsAtomicUnderConcurrency(t *testing.T) {
	f := newFixture(t, records.Spec{})
	created, err := f.col.Create(records.Record{"commands": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprint(created["id"])

	const writers = 40
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			_, err := f.col.Mutate(id, func(r records.Record) error {
				r["commands"] = append(r["commands"].([]any), n)
				return nil
			})
			if err != nil {
				t.Errorf("mutate: %v", err)
			}
		}(i)
	}
	wg.Wait()

	got, err := f.col.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	cmds, _ := got["commands"].([]any)
	if len(cmds) != writers {
		t.Fatalf("commands = %d, want %d (lost updates)", len(cmds), writers)
	}
}

func TestDeleteNotFoundAndAudit(t *testing.T) {
	f := newFixture(t, records.Spec{
		Events:   records.Events{Delete: "knowledge_delete"},
		Describe: func(_ string, r records.Record) string { return "删除知识 " + fmt.Sprint(r["id"]) },
	})
	created, err := f.col.Create(records.Record{})
	if err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprint(created["id"])
	if err := f.col.Delete(id); err != nil {
		t.Fatal(err)
	}
	if _, err := f.col.Get(id); !errors.Is(err, records.ErrNotFound) {
		t.Fatalf("get after delete = %v, want ErrNotFound", err)
	}
	if err := f.col.Delete(id); !errors.Is(err, records.ErrNotFound) {
		t.Fatalf("second delete = %v, want ErrNotFound", err)
	}
	if len(f.audit) != 1 || f.audit[0] != "knowledge_delete｜删除知识 "+id {
		t.Fatalf("audit = %v", f.audit)
	}
}

func TestListIsOrderedByKey(t *testing.T) {
	f := newFixture(t, records.Spec{})
	for i := 0; i < 3; i++ {
		if _, err := f.col.Create(records.Record{"n": i}); err != nil {
			t.Fatal(err)
		}
	}
	items := f.col.List()
	if len(items) != 3 {
		t.Fatalf("list = %d records", len(items))
	}
	for i, want := range []string{"id01", "id02", "id03"} {
		if items[i]["id"] != want {
			t.Fatalf("list[%d] = %v, want %s", i, items[i]["id"], want)
		}
	}
}

// TestWritesMarkOnlyTouchedRecords 断言记录模块与状态模块的接线：
// 一次创建只让一条记录变脏，Flush 只写那一条。
func TestWritesMarkOnlyTouchedRecords(t *testing.T) {
	backend := newMemBackend()
	st, err := state.Open(backend)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	col := records.New(records.Spec{Unit: st.Unit("items"), ID: func() string { return "fixed" }})

	if _, err := col.Create(records.Record{"n": "0"}); err != nil {
		t.Fatal(err)
	}
	// 同一键的后续写入只是重新标脏，不会产生新的记录行。
	for i := 1; i < 3; i++ {
		if _, err := col.Update("fixed", records.Record{"n": strconv.Itoa(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	writes := backend.writeList()
	if len(writes) != 1 || writes[0] != "put items/fixed" {
		t.Fatalf("writes = %v, want only the touched record", writes)
	}
}

func TestSaveUpsertsDerivedRecordAndKeepsCreatedAt(t *testing.T) {
	f := newFixture(t, records.Spec{})
	first, err := f.col.Create(records.Record{"status": "building"})
	if err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprint(first["id"])

	saved, err := f.col.Save(records.Record{"id": id, "status": "done"})
	if err != nil {
		t.Fatal(err)
	}
	if saved["created_at"] != first["created_at"] {
		t.Fatalf("created_at = %v, want preserved %v", saved["created_at"], first["created_at"])
	}
	if saved["status"] != "done" {
		t.Fatalf("saved record = %v, want derived status", saved)
	}
	if f.col.Len() != 1 {
		t.Fatalf("records = %d, want 1 (upsert, not duplicate)", f.col.Len())
	}
}
