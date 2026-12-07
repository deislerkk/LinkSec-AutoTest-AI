package store

import (
	"database/sql"
	"encoding/json"
	"path/filepath"
	"testing"
)

// TestSQLiteLegacyImportAndCompaction 验证旧版单元快照能一次性导入记录，
// 运行时按记录写入，关闭时再压回旧版快照格式。
func TestSQLiteLegacyImportAndCompaction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "linksec.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT);`); err != nil {
		t.Fatal(err)
	}
	legacy := map[string]string{
		"knowledge": `{"a":{"id":"a"},"b":{"id":"b"}}`,
		"users":     `{"admin":{"username":"admin"}}`,
	}
	for unit, blob := range legacy {
		if _, err := db.Exec(`INSERT INTO kv(k,v) VALUES(?,?)`, unit, blob); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	backend, err := openSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	units, err := backend.Units()
	if err != nil {
		t.Fatal(err)
	}
	if len(units) != 2 {
		t.Fatalf("units = %v, want knowledge + users", units)
	}
	all, err := backend.All("knowledge")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 || all["a"] == nil || all["b"] == nil {
		t.Fatalf("imported knowledge = %v", all)
	}
	if err := backend.Put("knowledge", "c", json.RawMessage(`{"id":"c"}`)); err != nil {
		t.Fatal(err)
	}
	if err := backend.Delete("knowledge", "b"); err != nil {
		t.Fatal(err)
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}

	// 关闭后是旧版格式：Python 端仍能按单元快照读取最新数据。
	db, err = sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var snapshot string
	if err := db.QueryRow(`SELECT v FROM kv WHERE k='knowledge'`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	var entries map[string]json.RawMessage
	if err := json.Unmarshal([]byte(snapshot), &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries["a"] == nil || entries["c"] == nil {
		t.Fatalf("compacted knowledge = %v, want a + c", entries)
	}
	if _, ok := entries["b"]; ok {
		t.Fatal("deleted record b survived compaction")
	}
	var recordCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM records`).Scan(&recordCount); err != nil {
		t.Fatal(err)
	}
	if recordCount != 0 {
		t.Fatalf("records after compaction = %d, want 0", recordCount)
	}
}

// TestSQLiteRecordRoundTrip 验证没有旧快照时的记录写入 / 删除 / 重新装载。
func TestSQLiteRecordRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fresh.db")
	backend, err := openSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.Put("knowledge", "a", json.RawMessage(`{"id":"a"}`)); err != nil {
		t.Fatal(err)
	}
	if err := backend.Put("knowledge", "b", json.RawMessage(`{"id":"b"}`)); err != nil {
		t.Fatal(err)
	}
	if err := backend.Delete("knowledge", "a"); err != nil {
		t.Fatal(err)
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}

	backend, err = openSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	all, err := backend.All("knowledge")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all["b"] == nil {
		t.Fatalf("reloaded knowledge = %v, want only b", all)
	}
}
