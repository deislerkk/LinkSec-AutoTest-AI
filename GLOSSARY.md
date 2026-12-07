# LinkSec·AutoTest AI — 领域词汇表

本文件定义代码、文档与架构评审共用的领域术语。架构评审与重构应使用这里的
名字，不要发明同义词。

## 治理

**受治理动作（Governed Action）**
: 一条需要经过治理裁决的路由：C2 指令、WebShell 执行、终端命令、技能包执行、
  Payload 生成等。由 `gov.Action` 描述，登记在 `gov.Catalog`，并在
  `gov.Router.Route` 注册路由时绑定。动作目录是权限、能力开关、危险命令与
  审批要求的唯一事实来源。

**治理裁决（Governance Decision）**
: `gov.Decide` 对一个受治理动作给出的结论：`allow`、`pending`（需人工审批）
  或 `deny`。裁决顺序固定为：权限 → 能力开关 → 危险命令 → 审批。裁决是纯
  函数，测试用表驱动覆盖。

**能力开关（Capability Flag）**
: 系统设置中的 `c2_enabled` / `webshell_enabled` / `terminal_enabled`。
  关闭时该能力的全部动作直接拒绝，审批不能豁免。

**审批单（Approval）**
: `pending` 状态的高危动作记录。保存 `action_id`、路径参数、解码后的请求体
  与请求人；状态机为 `pending → executing → executed | failed`。批准时由
  `gov.Governor.ExecuteApproved` 直接调用领域执行器，不经过 HTTP 回放。

**执行器（Executor）**
: `gov.Executor`：受治理动作的领域函数，输入是 `gov.Input`（路径参数、请求体、
  身份），返回领域结果或错误。审批通过后由 `ExecuteApproved` 直接调用；执行前用同一个
  `Decide` 复核，因此「创建审批时的规则」与「执行时的规则」永远同源。

**命令执行接缝（Runner）**
: `gov.Runner`：终端命令执行的接口。生产实现 `gov.ShellRunner` 带超时与
  `WaitDelay`；测试注入假实现，避免真实 shell 命令拖住测试机。

## 状态与持久化

**记录（Record）**
: 状态的最小持久化单位，由 `(unit, key)` 定位。`state.Unit.Put/Delete` 只标记
  一条记录为脏；持久化接缝不再接受「整单元快照」。

**状态模块（State Store）**
: `state.Store`：拥有进程内记录、脏集合与落盘时机。请求结束由 `flushAfter`
  调用 `Flush`，扫描等后台路径由定时器调用；handler 不决定何时写盘。

**脏集合（Dirty Set）**
: 已变更但尚未写后端的记录集合。`Flush` 取走当前脏集合并逐条写穿；写盘期间
  的新变更留在下一批，写失败的记录重新标脏。

**写穿（Write-through）**
: 变更先写内存并标记脏记录，`Flush` 才写后端。写入量与本次变更的记录数成正比，
  与平台总数据量无关。

**扫描日志流（Scan Log Stream）**
: 扫描日志是独立单元 `scan_logs` 中的逐条记录（key 为 `scanID/序号`）；
  扫描元数据在 `scans` 单元。追加一条日志只写一条新记录，改一条知识或用户
  不会重写任何扫描日志。

**记录写入接缝（Store Backend）**
: `store.Backend`：`Units` / `All` / `Put` / `Delete` / `Close`。SQLite 与
  Postgres 是同一接缝的两个适配器；旧版 `kv` 单元快照在打开时导入记录，
  正常关闭时压缩回去。
