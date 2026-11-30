package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// postgresBackend 生产后端：单元映射为 kv(k text primary key, v jsonb)。
// DSN 由 LINKSEC_PG_DSN 提供（如 postgres://user:pass@host:5432/linksec）。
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
		k text PRIMARY KEY, v jsonb NOT NULL);`); err != nil {
		return nil, err
	}
	return &postgresBackend{pool: pool}, nil
}

func (p *postgresBackend) LoadAll() (map[string]map[string]json.RawMessage, error) {
	rows, err := p.pool.Query(context.Background(), `SELECT k, v FROM kv`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]json.RawMessage{}
	for rows.Next() {
		var k string
		var v json.RawMessage
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		if !strings.Contains(k, "/") {
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(v, &obj); err != nil {
				continue
			}
			out[k] = obj
		}
	}
	return out, rows.Err()
}

func (p *postgresBackend) Save(unit string, entries map[string]json.RawMessage) error {
	blob, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	_, err = p.pool.Exec(context.Background(),
		`INSERT INTO kv(k,v) VALUES($1,$2)
		 ON CONFLICT(k) DO UPDATE SET v = excluded.v`, unit, blob)
	return err
}

func (p *postgresBackend) Delete(unit, key string) error {
	var v json.RawMessage
	if err := p.pool.QueryRow(context.Background(),
		`SELECT v FROM kv WHERE k=$1`, unit).Scan(&v); err != nil {
		return nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(v, &obj); err != nil {
		return err
	}
	delete(obj, key)
	return p.Save(unit, obj)
}

func (p *postgresBackend) Close() error { p.pool.Close(); return nil }
