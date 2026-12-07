package store

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

// sqliteBackend 使用 kv 表保存旧版单元快照，records 表保存运行时的记录。
// 旧库（Python 版 linksec.db）在打开时被导入 records，随后以记录粒度写入；
// Close 再把 records 压回 kv，旧读取方仍能读到最新数据。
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
		CREATE TABLE IF NOT EXISTS records (unit TEXT NOT NULL, k TEXT NOT NULL, v TEXT NOT NULL,
			PRIMARY KEY (unit, k));
		CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);`); err != nil {
		return nil, err
	}
	b := &sqliteBackend{db: db}
	if err := b.importLegacy(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return b, nil
}

// importLegacy 把旧版单元快照拆成记录，并在同一事务里删除旧快照行。
// 若 records 已有同键记录（例如上次进程异常退出），保留较新的记录。
func (s *sqliteBackend) importLegacy() error {
	rows, err := s.db.Query(`SELECT k, v FROM kv`)
	if err != nil {
		return err
	}
	type legacyRow struct{ k, v string }
	var legacy []legacyRow
	for rows.Next() {
		var row legacyRow
		if err := rows.Scan(&row.k, &row.v); err != nil {
			rows.Close()
			return err
		}
		legacy = append(legacy, row)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if len(legacy) == 0 {
		return nil
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, row := range legacy {
		if unit, key, ok := strings.Cut(row.k, "/"); ok {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO records(unit, k, v) VALUES(?,?,?)`,
				unit, key, row.v); err != nil {
				return err
			}
			if _, err := tx.Exec(`DELETE FROM kv WHERE k=?`, row.k); err != nil {
				return err
			}
			continue
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal([]byte(row.v), &obj); err != nil {
			continue // 保留脏数据，不静默删除
		}
		for key, blob := range obj {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO records(unit, k, v) VALUES(?,?,?)`,
				row.k, key, string(blob)); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`DELETE FROM kv WHERE k=?`, row.k); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *sqliteBackend) Units() ([]string, error) {
	rows, err := s.db.Query(`SELECT DISTINCT unit FROM records ORDER BY unit`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var unit string
		if err := rows.Scan(&unit); err != nil {
			return nil, err
		}
		out = append(out, unit)
	}
	return out, rows.Err()
}

func (s *sqliteBackend) All(unit string) (map[string]json.RawMessage, error) {
	rows, err := s.db.Query(`SELECT k, v FROM records WHERE unit=?`, unit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]json.RawMessage{}
	for rows.Next() {
		var key, v string
		if err := rows.Scan(&key, &v); err != nil {
			return nil, err
		}
		out[key] = json.RawMessage(v)
	}
	return out, rows.Err()
}

func (s *sqliteBackend) Put(unit, key string, blob json.RawMessage) error {
	_, err := s.db.Exec(`INSERT INTO records(unit, k, v) VALUES(?,?,?)
		ON CONFLICT(unit, k) DO UPDATE SET v=excluded.v`, unit, key, string(blob))
	return err
}

func (s *sqliteBackend) Delete(unit, key string) error {
	_, err := s.db.Exec(`DELETE FROM records WHERE unit=? AND k=?`, unit, key)
	return err
}

// Close 把 records 压回 kv 单元快照后关闭。压缩在单个事务里完成：
// 失败则保留 records，下次启动仍能恢复。
func (s *sqliteBackend) Close() error {
	if err := s.compact(); err != nil {
		_ = s.db.Close()
		return err
	}
	return s.db.Close()
}

func (s *sqliteBackend) compact() error {
	rows, err := s.db.Query(`SELECT unit, k, v FROM records`)
	if err != nil {
		return err
	}
	units := map[string]map[string]json.RawMessage{}
	for rows.Next() {
		var unit, key, v string
		if err := rows.Scan(&unit, &key, &v); err != nil {
			rows.Close()
			return err
		}
		entries := units[unit]
		if entries == nil {
			entries = map[string]json.RawMessage{}
			units[unit] = entries
		}
		entries[key] = json.RawMessage(v)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if len(units) == 0 {
		return nil
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for unit, entries := range units {
		blob, err := json.Marshal(entries)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO kv(k,v) VALUES(?,?)
			ON CONFLICT(k) DO UPDATE SET v=excluded.v`, unit, string(blob)); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM records`); err != nil {
		return err
	}
	return tx.Commit()
}
