# Postgres 迁移与数据模型 v2 设计（v3.9.0 规划稿）

> 本文为 ADR（架构决策记录）性质的设计稿，落地实施在 v4.0.0。

## 一、动机

当前存储为「进程内存 + SQLite JSON 快照」，存在三类问题：

1. **多 worker 状态分裂**：gunicorn 多进程时内存存储互不可见（当前生产配置 2 workers 已受影响）。
2. **无关联查询能力**：漏洞↔资产↔组件↔攻击链的关联全靠应用层遍历 JSON，血缘/覆盖度分析不可行（对照 ARTEX 双图差距所在）。
3. **重启丢运行态**：运行中任务靠 v3.9.0 的 interrupted 标记补救，但无法真正恢复执行。

## 二、目标架构

```
Flask API 层（无状态，多 worker）
   │
   ▼
Storage 抽象接口（storage.py 重构为 backend 接口）
   ├── SQLiteBackend（当前，保留为轻量默认）
   └── PostgresBackend（生产推荐，v4.0 实现）
```

- 保留现有 `storage.register/save/load` 语义做兼容层，迁移期间两后端并存。
- Postgres 使用 `psycopg[binary]`，DSN 由 `LINKSEC_DB` 扩展为 `LINKSEC_PG_DSN`（如 `postgres://…`）自动切换。

## 三、数据模型 v2（双图雏形）

### 3.1 资产图（全局共享真值库）

| 表 | 关键字段 | 说明 |
|----|---------|------|
| `assets` | id, type(domain/subdomain/ip/service/endpoint), value, **dedup_key**(程序计算), parent_id, company | 在现有资产台账上升级：加层级父子关系与程序去重键 |
| `components` | id, asset_id, name, version, cpe | 组件挂资产 |
| `vulns` | id, asset_id, component_id, cve, cvss, status | 漏洞挂资产/组件 |

去重键规则（程序计算，不依赖 agent）：domain 规范化小写去点、ip 用 ipaddress 规范化、service 用 ip:port:proto。

### 3.2 探索图（每任务推进链）

| 表 | 关键字段 | 说明 |
|----|---------|------|
| `exploration_nodes` | id, task_id, kind(goal/intent/fact/finding/hint), payload(jsonb) | 意图/事实/发现 |
| `exploration_edges` | from_id, to_id, kind(spawns/derived_from/yields/proves) | 血缘 |
| `exploration_anchors` | node_id, asset_id | 锚点（覆盖度来源） |
| `attacks_chains` | 现有攻击链表并入，作为 finding 链的可视化层 | |

### 3.3 运行态

| 表 | 说明 |
|----|------|
| `task_queue` | 持久任务队列（pending/running/interrupted/done），worker 轮询领取；重启后可恢复 |
| `settings` | 系统设置（替代内存 `_settings`） |

## 四、迁移步骤（v4.0.0 实施）

1. `storage.py` 拆接口：`StorageBackend` 抽象 + `SQLiteBackend` + `PostgresBackend`；`register()` 兼容层保留（快照模式），新模块直接走 ORM/原生 SQL。
2. 新模块（探索图、任务队列）先落在 Postgres；旧模块（资产/组件/漏洞）迁移：启动时从 SQLite 快照自动导入 Postgres（一次性 `import_legacy()`）。
3. `LINKSEC_PG_DSN` 存在 → 使用 PostgresBackend；否则回退 SQLite（单机轻量部署不受影响）。
4. gunicorn workers 无状态化：所有共享状态移入 DB；`ext_v3` 的内存字典改为启动时装载的缓存 + 写穿更新。
5. 测试：单进程 SQLite 回归、多 worker Postgres 一致性、重启恢复（任务队列恢复执行）。

## 五、兼容策略

- 现有 REST API 不变（前端零改动）。
- SQLite 单文件部署路径保留（Kali 直接部署/轻量场景）。
- Docker 正式版 compose 增加可选 `postgres` 服务（profile: pg），默认仍 SQLite。

## 六、风险

- scrypt 密码哈希、审批一次性凭证等安全机制与存储解耦，迁移时逐项回归。
- JSON 快照里的旧数据导入需做字段映射校验，防脏数据。
- 新增 psycopg 依赖：仅 Postgres 路径需要，`requirements-pg.txt` 单独维护。
