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

## 扫描

**扫描引擎（Scan Engine）**
: `scanner.Engine`：拥有扫描记录、漏洞记录与扫描 goroutine。对外只有两个扫描
  方法：`Start` 启动一次扫描，`Snapshot` 取一份值拷贝视图；外部拿不到
  `*model.Scan` 共享指针。

**扫描快照（Scan Snapshot）**
: `Snapshot` 返回的 `model.Scan` 值拷贝（含日志、阶段、主机与端口）。SSE 与
  handler 只读快照，扫描 goroutine 在引擎锁内写状态，二者不会竞争同一对象。

**扫描阶段（Stage）**
: `Profiles` 中的一个阶段 ID；实现登记在 `stageTable`，编排循环只查表，不再
  switch。阶段代码通过 `stageRun` 写状态，同样拿不到共享指针。

**扫描终态（Scan Status）**
: `ResolveStatus` 的判定：有工具阶段却 0 工具执行 → `failed`；有警告 →
  `completed_with_warnings`；否则 `completed`；用户中止为 `stopped`。

**工具执行接缝（Tool Executor）**
: `scanner.Executor`：输入 `Command`（工具名、参数、超时），输出 `Output`
  （退出码、stdout、stderr）。生产实现 `OSExecutor` 带超时与 `WaitDelay`；
  测试用 `scanner/scannertest` 的假执行器，扫描测试不启动任何真实工具。

**工具探针（Toolbox）**
: `scanner.Toolbox`：`Path` 只做 LookPath，`Probe` 做有超时、有缓存的版本探测。
  扫描阶段与 `/api/tools/*` 共用同一探针，`Refresh` 后新装工具无需重启进程。

**解析产物（Finding）**
: 解析函数（`parseNmapXML` / `parseNmapVulnXML` / `parseNuclei` / `parseNikto` /
  `parseHydra`）的返回值：纯值的漏洞候选，未分配 ID、未入库。解析测试只用
  XML/文本 fixture，不需要安装工具。

**漏洞登记（Vuln Registry）**
: 引擎内部负责分配漏洞 ID、入库、关联扫描、状态机（`detected` / `confirmed` /
  `exploited` / `remediated`）与风险评分的部分。

## 工具

**工具目录（Tool Catalog）**
: `tools.Catalog`：工具 schema 的唯一事实来源。内部工具由 `httpapi` 注册
  （契约、领域实现、所需二进制、超时）；外部 MCP 工具经 `tools.Provider`
  接缝并入同一目录。`/api/tools` 只序列化这个目录。

**工具调用器（Tool Invoker）**
: `tools.Invoker.Call`：所有工具调用的唯一执行入口。门控（未知工具、参数、
  白名单、预算）、内部工具超时、结果截断与证据只在这里施加；外部 MCP 的传输
  超时由适配器按 server 配置施加。适配器只负责执行。

**工具白名单（Tool Allowlist）**
: 智能体记录里的 `tools` 二进制名列表。`Catalog.Allowed` 把它翻译成目录工具
  名：内部工具声明所需二进制，空白名单只放行通用工具（如事实黑板、报告），
  不放行扫描或爆破。白名单由调用器执行，不是调用方的自觉。

**工具证据（Tool Evidence）**
: `tools.Evidence`：一次工具调用的独立记录（工具名、来源、发起方、会话、
  参数/结果摘要、耗时、门控状态）。写入 `tool_evidence` 单元，经
  `/api/tools/evidence` 独立查询；不寄生在攻击链里。

## AI 与用量

**模型供应商（Provider）**
: `ai.Provider`：`Chat(ctx, Request) (Response, error)` + `Model()`。生产适配器是
  OpenAI 兼容 HTTP（HTTP 经 `ai.Doer` 接缝注入，默认 120s 超时）；未配置
  Key 时装配显式 `Mock` 适配器。两个适配器说明接缝是真实的，测试注入假
  Provider / 假 Doer，不联网。

**分析模块（Analyzer）**
: `ai.Analyzer`：一次分析的全部政策——提示词边界、供应商调用、错误分类与
  用量记账。对外只有 `Analyze` 与 `AnalyzeDeep`（分析与复核两轮，用量相加）。
  失败返回带类别的 error，不用空字符串表示失败。

**用量（Usage）**
: `ai.Usage`：输入/输出/合计 token、`Estimated`（估算还是供应商计量）与
  `Calls`（产生这些用量的调用次数）。用量只有一条来源：供应商响应
  （mock 适配器按字符数估算并标记 `Estimated=true`），调用方不自己填数字。

**Token 台账（Token Ledger）**
: `token_records` 单元中的逐条用量记录，经 `ai.Ledger` 接缝写入。每条记录
  带 `model`、`estimated`、`calls` 与三个 token 数；聚合视图的 `estimated`
  取并集。分析模块是唯一写入方，handler 不再传 token 数字。

**智能体循环（Agent Loop）**
: `ai.Agent.Run`：确定性计划（扫描 → 未失败且要求报告时生成报告）+ 观察驱动
  的停止条件。工具经 `ai.Tools` 接缝执行（生产适配器 = `tools.Invoker`），
  轮数受 `max_iters` 与硬上限约束，停止原因为 `done` / `tool_failed` /
  `max_iterations` / `canceled` / `no_plan`。工具失败即停，`iterations` 是
  真实执行轮数；没有模型调用时用量为零。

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

**记录集合（Record Collection）**
: `records.Collection`：一类记录的唯一入口，拥有 `Create` / `Get` / `Update` /
  `Mutate` / `Delete` / `Save` / `List`。键策略、可写字段、保留字段、创建默认值、
  不变量校验、审计与脏标记都在模块内施加；`state.Unit` 是它的存储细节，
  handler 不再直接持有单元。`Mutate` 在集合锁内完成读改写，追加子记录与
  状态迁移不会丢字段。领域规则集中在 `records.Spec`。

**记录动作（Record Ops）**
: `recordOps`：记录集合的标准 GET/PUT/DELETE HTTP 适配器。handler 只保留
  方法分派与状态码映射，15 类记录共用这一份实现。

## 后端收敛与契约

**后端收敛（Backend Convergence）**
: 同一套领域规则只有一个可执行实现。Python 基线实现已经删除；它的路由清单
  与响应样例降级为契约夹具，不参与执行，也不构成第二份业务代码。

**路由清单（Route Inventory）**
: `gov.Router.Routes()` 返回的只读视图：method、path、是否受治理、动作 ID。
  它来自正在装配的路由表，不是从源码或文档抄写的副本。

**契约夹具（Contract Fixture）**
: `contract/` 下的 `legacy-python-routes.json`（旧版路由清单）与
  `api-contract.json`（当前 Go 路由表 + 空状态样例响应）。`internal/contract`
  负责加载与比对；测试从真实 Server 读取路由和样例响应，因此夹具不会手写漂移。

**契约闸门（Contract Gate）**
: `TestAPIContract`：旧版每条 method + path 必须仍在 Go 路由表中；当前路由
  （含治理动作）与夹具一致；每个样例的状态码、Content-Type 与响应体一致。
  它用内存存储与假扫描引擎运行，不监听端口、不启动真实工具、不调用真实 LLM。
