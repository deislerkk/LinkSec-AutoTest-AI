// Package store 是持久化接缝：按「记录」读写 JSON，而不是整单元覆盖。
//
// 记录由 (unit, key) 定位。SQLite 与 Postgres 是同一接缝下的两个适配器：
//   - 运行时只写变更过的记录，写入量与本次变更成正比；
//   - 启动时把旧版「单元快照」（kv 表中的 unit → object）一次性导入 records；
//   - 正常关闭时把 records 压回 kv 单元快照，保证旧库读取方仍能读到最新数据。
//
// LINKSEC_PG_DSN 存在 → Postgres；否则 SQLite（开发/轻量部署默认）。
package store

import (
	"encoding/json"
	"errors"

	"linksec/goserver/internal/config"
)

var ErrNotFound = errors.New("store: not found")

// Backend 持久化后端接口。粒度是记录，不是单元。
type Backend interface {
	// Units 列出已有记录所属的单元名（启动装载用）。
	Units() ([]string, error)
	// All 读取单元全部记录：key → 原始 JSON。
	All(unit string) (map[string]json.RawMessage, error)
	// Put 写入单条记录。
	Put(unit, key string, blob json.RawMessage) error
	// Delete 删除单条记录；不存在视为成功。
	Delete(unit, key string) error
	// Close 压缩到旧版单元快照并释放连接。
	Close() error
}

// Open 按配置打开后端：LINKSEC_PG_DSN 优先 Postgres，否则 SQLite。
func Open(cfg *config.Config) (Backend, error) {
	if cfg.PGDSN != "" {
		return openPostgres(cfg.PGDSN)
	}
	return openSQLite(cfg.DBPath)
}
