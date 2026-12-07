package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// postgresBackend 使用 kv 表保存旧版单元快照，records 表保存运行时的记录。
// 运行时按记录写入；Close 时把 records 压回 kv 单元快照。
type postgresBackend struct {
	pool *pgxpool.Pool
}

func openPostgres(dsn string) (Backend, error) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		return nil, fmt.Errorf("postgres ping: %w", err)
	}
	if _, err := pool.Exec(ctx, `CREATE TABLE IF NOT EXISTS kv (
			k text PRIMARY KEY, v jsonb NOT NULL);
		CREATE TABLE IF NOT EXISTS records (
			unit text NOT NULL, k text NOT NULL, v jsonb NOT NULL,
			PRIMARY KEY (unit, k));`); err != nil {
		return nil, err
	}
	b := &postgresBackend{pool: pool}
	if err := b.importLegacy(); err != nil {
		pool.Close()
		return nil, err
	}
	return b, nil
}

func (p *postgresBackend) importLegacy() error {
	ctx := context.Background()
	rows, err := p.pool.Query(ctx, `SELECT k, v FROM kv`)
	if err != nil {
		return err
	}
	type legacyRow struct {
		k string
		v json.RawMessage
	}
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

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	for _, row := range legacy {
		if unit, key, ok := strings.Cut(row.k, "/"); ok {
			if _, err := tx.Exec(ctx, `INSERT INTO records(unit, k, v) VALUES($1,$2,$3)
				ON CONFLICT (unit, k) DO NOTHING`, unit, key, row.v); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM kv WHERE k=$1`, row.k); err != nil {
				return err
			}
			continue
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(row.v, &obj); err != nil {
			continue // 保留脏数据，不静默删除
		}
		for key, blob := range obj {
			if _, err := tx.Exec(ctx, `INSERT INTO records(unit, k, v) VALUES($1,$2,$3)
				ON CONFLICT (unit, k) DO NOTHING`, row.k, key, blob); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM kv WHERE k=$1`, row.k); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (p *postgresBackend) Units() ([]string, error) {
	rows, err := p.pool.Query(context.Background(),
		`SELECT DISTINCT unit FROM records ORDER BY unit`)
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

func (p *postgresBackend) All(unit string) (map[string]json.RawMessage, error) {
	rows, err := p.pool.Query(context.Background(),
		`SELECT k, v FROM records WHERE unit=$1`, unit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]json.RawMessage{}
	for rows.Next() {
		var key string
		var v json.RawMessage
		if err := rows.Scan(&key, &v); err != nil {
			return nil, err
		}
		out[key] = v
	}
	return out, rows.Err()
}

func (p *postgresBackend) Put(unit, key string, blob json.RawMessage) error {
	_, err := p.pool.Exec(context.Background(),
		`INSERT INTO records(unit, k, v) VALUES($1,$2,$3)
		 ON CONFLICT (unit, k) DO UPDATE SET v = excluded.v`, unit, key, blob)
	return err
}

func (p *postgresBackend) Delete(unit, key string) error {
	_, err := p.pool.Exec(context.Background(),
		`DELETE FROM records WHERE unit=$1 AND k=$2`, unit, key)
	return err
}

func (p *postgresBackend) Close() error {
	ctx := context.Background()
	if err := p.compact(ctx); err != nil {
		p.pool.Close()
		return err
	}
	p.pool.Close()
	return nil
}

func (p *postgresBackend) compact(ctx context.Context) error {
	rows, err := p.pool.Query(ctx, `SELECT unit, k, v FROM records`)
	if err != nil {
		return err
	}
	units := map[string]map[string]json.RawMessage{}
	for rows.Next() {
		var unit, key string
		var v json.RawMessage
		if err := rows.Scan(&unit, &key, &v); err != nil {
			rows.Close()
			return err
		}
		entries := units[unit]
		if entries == nil {
			entries = map[string]json.RawMessage{}
			units[unit] = entries
		}
		entries[key] = v
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if len(units) == 0 {
		return nil
	}

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	for unit, entries := range units {
		blob, err := json.Marshal(entries)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO kv(k,v) VALUES($1,$2)
			ON CONFLICT (k) DO UPDATE SET v = excluded.v`, unit, blob); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM records`); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
