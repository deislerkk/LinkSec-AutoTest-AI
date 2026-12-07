// Package store 存储后端抽象（v4.0：Go 化 + Postgres 合并里程碑）。
//
// 语义沿用 Python 版 storage 的「KV 快照单元」（unit → key → JSON 值）：
//   - SQLite 后端与 Python 版 linksec.db 同构（表 kv(k,v)），可直接读取旧库，单机迁移零成本；
//   - Postgres 后端将单元映射到表 kv(k text primary key, v jsonb)；
//   - LINKSEC_PG_DSN 存在 → Postgres；否则 SQLite（开发/轻量部署默认）。
package store

import (
	"encoding/json"
	"errors"

	"linksec/goserver/internal/config"
)

var ErrNotFound = errors.New("store: not found")

// Backend 持久化后端接口。
type Backend interface {
	// LoadAll 读取全部单元快照：unit → (key → 原始 JSON)。
	LoadAll() (map[string]map[string]json.RawMessage, error)
	// Save 整单元覆盖写入。
	Save(unit string, entries map[string]json.RawMessage) error
	// Delete 删除单元内一个键。
	Delete(unit, key string) error
	// Close 释放连接。
	Close() error
}

// Open 按配置打开后端：LINKSEC_PG_DSN 优先 Postgres，否则 SQLite。
func Open(cfg *config.Config) (Backend, error) {
	if cfg.PGDSN != "" {
		return openPostgres(cfg.PGDSN)
	}
	return openSQLite(cfg.DBPath)
}
