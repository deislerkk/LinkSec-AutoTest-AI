package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

// sqliteBackend 与 Python 版 linksec.db 同构：表 kv(k TEXT PRIMARY KEY, v TEXT)。
// 可直接打开旧库（k=单元名，v=整单元 JSON 对象），单机迁移零成本。
type sqliteBackend struct {
	db *sql.DB
}

func openSQLite(path string) (Backend, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil && filepath.Dir(path) != "." {
		return nil, err
	}
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite 单写者
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
		CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);`); err != nil {
		return nil, err
	}
	return &sqliteBackend{db: db}, nil
}

func (s *sqliteBackend) LoadAll() (map[string]map[string]json.RawMessage, error) {
	rows, err := s.db.Query(`SELECT k, v FROM kv`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]json.RawMessage{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		if !strings.Contains(k, "/") {
			// 单元快照：v 是整单元 JSON 对象
			var obj map[string]json.RawMessage
			if err := json.Unmarshal([]byte(v), &obj); err != nil {
				continue // 忽略脏数据
			}
			out[k] = obj
		}
	}
	return out, rows.Err()
}

func (s *sqliteBackend) Save(unit string, entries map[string]json.RawMessage) error {
	blob, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO kv(k,v) VALUES(?,?)
		ON CONFLICT(k) DO UPDATE SET v=excluded.v`, unit, string(blob))
	return err
}

func (s *sqliteBackend) Delete(unit, key string) error {
	// 单元级删除：读-改-写
	rows := s.db.QueryRow(`SELECT v FROM kv WHERE k=?`, unit)
	var v string
	if err := rows.Scan(&v); err != nil {
		return nil // 不存在即视为删除成功
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(v), &obj); err != nil {
		return err
	}
	delete(obj, key)
	return s.Save(unit, obj)
}

func (s *sqliteBackend) Close() error { return s.db.Close() }

// 兼容：Printf 风格错误信息（供调用方透传）
func errf(format string, a ...any) error { return fmt.Errorf(format, a...) }
