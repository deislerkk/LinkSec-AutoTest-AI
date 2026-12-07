# 0006. 记录集合：15 类记录共用一个 CRUD 模块

- 状态：已接受
- 日期：2026-12-07
- 相关模块：`goserver/internal/records`、`goserver/internal/httpapi`
- 相关决策：ADR-0002（记录粒度写穿与状态模块）

## 背景

ADR-0002 把持久化的粒度降到记录，`state.Unit` 只提供 `Get / Put / Delete /
List`。这层接缝很薄：接口与实现几乎同宽，调用方仍要自己完成「取记录 → 判空
→ 改 map → 写回 → 记审计」。同一段流程在 15 类记录上各写了一遍：

- `projects` / `chains` / `knowledge` / `skills` / `tasks` / `notifications` /
  `approvals` / `c2_sessions` / `webshells` / `assets` / `components` /
  `bot_channels` / `agents` / `code_audit_jobs` / `token_records`；
- 29 处相同的 404 文案，31 处 `var d map[string]any` 合并循环；
- 「哪些字段可改」没有统一规则：project 过滤 `id/created_at`，agent 只允许
  5 个字段，其余记录任意覆盖；
- 审计靠每个 handler 记得调用 `s.Audit`，漏掉就静默丢失；
- 读改写分散在 handler：C2 追加指令、攻击链追加步骤、资产链接漏洞都是
  `Get`（解码副本）→ 修改 → `Put`，并发请求会互相覆盖字段；
- 测试面是 `map[string]json.RawMessage` 与裸 JSON，字段策略无法单独断言。

删除其中任一处 `kvUnit` 用法不会让复杂度消失，只会把它挪到另一个 handler。
这正是需要深化的信号。

## 决策

### 一个记录集合模块：`records.Collection`

`internal/records` 拥有一类记录的全部写入语义，对外只有七个方法：

```
Create(Record) (Record, error)     // 分配/校验键、补默认值、审计
Get(key) (Record, error)           // 解码副本
Update(key, patch) (Record, error) // 字段白名单 + 保留字段 + 校验 + 审计
Mutate(key, fn) (Record, error)    // 集合锁内的原子读改写
Delete(key) error                  // 不存在返回 ErrNotFound，并审计
Save(Record) (Record, error)       // 派生记录的 upsert（扫描派生攻击链、内置模板）
List() []Record                    // 按 key 稳定排序
```

类别用 `errors.Is` 判定（`ErrNotFound` / `ErrConflict` / `ErrInvalid`），
HTTP 状态码映射属于 `httpapi`，不进入记录模块。

`Spec` 是唯一声明领域差异的地方：键策略（`Key`，同时承担 ID 校验）、可写
字段（`Writable`）、额外保留字段（`Immutable`）、创建默认值（`OnCreate`）、
整条记录不变量（`Validate`）、审计事件与文案（`Events` / `Describe`）。
`state.Unit` 只出现在 `Spec.Unit` 里，handler 不再持有任何单元。

### handler 只保留 HTTP 语义

- `httpapi.collections` 在一处声明 15 条 `Spec`；新增一类记录 = 加一条 Spec。
- `recordOps` 是唯一的 GET/PUT/DELETE 适配器，按路径参数取键，错误经
  `writeRecordError` 映射为 404/400/500。
- 领域动作（审批状态机、C2 指令、攻击链步骤、资产链接、项目黑板、组件提取）
  用 `Mutate` 表达「读改写」，不再在 handler 里拼 `Get + Put`。

### 审计是写路径的一部分

审计事件名保持与前端 `AuditPage` 的既有映射一致（`project_create`、
`knowledge_create`、`asset_create`、`agent_update` …），只是从 handler 的
「记得调用」变成记录模块的写入步骤。没有声明事件的动作（如审批单创建）继续
由领域动作自己记录。

## 后果

- 15 类记录的字段策略成为可断言的 `Spec` 数据；`records` 包的测试直接覆盖
  身份分配、白名单、保留字段、校验、审计与脏标记粒度。
- 读改写有了 locality：同一集合的并发写入串行化，C2 指令与攻击链步骤不再
  丢字段。跨集合的写入仍由各领域动作自己排序（例如资产合并先改目标再删来源）。
- 审计不再依赖 handler 记忆；写入与审计在同一次调用里发生。
- handler 行数显著下降：15 个 `xxxOps` 六步块收敛为一个 `recordOps`。
- 行为统一带来的可见变化：`DELETE` 不存在的记录从「200 + deleted」变成
  404；`created_at` / `updated_at` 由模块维护，部分响应新增 `updated_at`。
  API 契约夹具只忽略时间戳字段，其余形状不变。
- 测试资源仍然受限：`make test` 用 `-p 2 -parallel 2`、`GOMAXPROCS=2`、
  `GOMEMLIMIT=768MiB`、120s 总超时；`records` 的并发测试只起 40 个 goroutine，
  全部写入内存后端，不接触真实存储或工具。

## 被否决的替代方案

- **继续用 `state.Unit`，只在 handler 里抽工具函数**：每个 handler 仍要决定
  何时校验、何时审计、如何合并字段，漏掉一处就退化，测试面仍是裸 JSON。
- **每类记录一个强类型 struct 的泛型仓储**：编译期更安全，但 15 类记录的
  响应形状由契约夹具与前端共享，改类型会牵动全部 handler 与序列化；本次先
  把机制收进一个模块，保留 `map[string]any` 的线上形状。
- **把 HTTP 状态码映射放进记录模块**：记录模块会依赖 `net/http`，领域错误与
  传输语义混在一起；映射留在 `httpapi.writeRecordError` 一处即可。
- **让 `Mutate` 自动记审计**：追加指令、链接漏洞、项目黑板都是领域动作，
  事件名与文案由动作拥有；自动审计只会制造无意义的事件。
