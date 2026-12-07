# 0004. 工具目录与工具调用器：一个目录、一个入口、一套证据

- 状态：已接受
- 日期：2026-12-07
- 相关模块：`goserver/internal/tools`、`goserver/internal/httpapi`、`goserver/internal/mcpclient`
- 相关决策：ADR-0002（记录粒度写穿）、ADR-0003（扫描引擎）
- 后续：ADR-0005 已删除 Python schema 副本与整个 Python 执行后端。

## 背景

工具层曾有三套事实来源与三条执行路径：

1. **目录与能力不一致**：`GET /api/tools` 公布 7 个内部工具 + 外部 MCP 工具，
   但 `POST /api/tools/call` 只接受外部工具，内部工具一律 400。智能体运行
   又绕过目录，按「白名单里有扫描工具就跑 `full_pentest`」硬编码，白名单里
   写 `nmap` 与写 `hydra` 得到同一个行为。
2. **schema 硬编码**：内部工具 schema 在 Go `internalToolSchemas` 与 Python
   `AGENT_TOOLS_SCHEMA` 各一份，字段与描述已经开始漂移。
3. **门控与策略分散**：enabled/allowlist 在 `mcpclient`，会话预算在
   `mcpclient`，参数上限与结果截断在 `mcpclient`，证据在 `httpapi` 且被塞进
   攻击链存储的固定 id `agent-tools-evidence`。内部工具没有经过任何一层；
   新增一种工具就要在三个地方各补一遍。
4. **证据不可查询**：工具调用证据寄生在攻击链的 `nodes/steps` 里，无法按
   会话、工具或门控状态独立断言；攻击链与工具调用是两种记录，混在一起
   让两边都难以演进。

## 决策

### 一个目录：`tools.Catalog`

- 内部工具在 `httpapi.registerInternalTools` 注册：`Name / Description /
  Parameters / Binaries / Timeout / Run`。schema 与领域实现同居，新增工具只
  加一条注册。
- 外部 MCP 工具经 `tools.Provider` 接缝进入同一目录。生产实现是
  `mcpclient.Manager`（`ExternalTools` / `ServerExists` / `CallExternal`），
  测试用假 provider；两个适配器说明接缝是真实的。
- 目录是 schema 的唯一来源：`GET /api/tools` 直接序列化目录快照，不再有第二
  份 `internalToolSchemas`。未启用 server 的工具也解析得到，交给适配器输出
  确定性的门控原因（防 LLM 幻觉调用）。
- `Catalog.Allowed(binaries)` 把智能体的二进制白名单翻译成目录工具名：
  内部工具声明它需要的二进制（扫描类工具声明全部扫描工具），空 `Binaries`
  表示通用工具。**空白名单放行通用工具，但绝不放行扫描/爆破**；目录里有
  工具不等于该智能体能调。

### 一个入口：`tools.Invoker.Call`

所有工具调用——HTTP `POST /api/tools/call`、智能体运行、`POST /api/ai/agent`
——都走同一个 `Call(ctx, Request)`。调用器是唯一施加策略的地方：

- **门控**：未知工具、参数不是 JSON 对象、参数超限、智能体白名单、会话预算；
- **超时**：内部工具默认 30s，工具可覆盖（`nmap_scan` 为 30min）；外部 MCP 调用由适配器按 per-server 超时施加，调用器不重复设界；
- **预算**：每个会话内部 + 外部工具合计 50 次（来自 `mcp.json` 的
  `max_calls_per_session`）。预留配额在调用前完成，适配器门控拒绝会释放配额，
  因此被拒绝的调用不占预算；
- **截断与落盘**：结果超过 50KB 截断，原文件写入 `result_dir`；
- **证据**：每次调用（含被拒绝）生成一条 `Evidence`，经 `Recorder` 接缝写
  入 `tool_evidence` 单元；
- **错误分类**：`ErrUnknownTool` / `ErrBadArgs` 是调用方错误（HTTP 400），
  `Meta.Gated` 是门控拒绝（HTTP 200 + 原因），其它是执行失败（HTTP 502）。

`mcpclient` 退回为纯传输适配器：只保留 enabled / tools_allowlist / 传输超时
这些配置层门控，不再自带会话预算、参数上限、结果截断与证据。

### 一套证据：`tool_evidence` 记录

证据是独立记录类型（`unit=tool_evidence`，key 为时间前缀 ID），字段包括
工具名、来源、server/远端工具、发起方、会话、参数摘要、结果摘要、耗时、
是否门控与门控原因。`GET /api/tools/evidence` 支持按 `tool /
conversation_id / gated / limit` 查询；超过 500 条删除最旧记录。工具调用不再
写攻击链的 `agent-tools-evidence` 容器。

### 智能体只认识 `Call`

`runAgentWithWhitelist` 与 `/api/ai/agent` 不再直接调用扫描引擎：它们把工具
名、参数、白名单与会话 ID 交给调用器。reporter 的空白名单只允许通用工具，
因此不会隐式解锁扫描；没有扫描任务时 `create_report` 返回错误，结果如实
记录，不再编造五段式文本。

## 后果

- 目录承诺与能力一致：7 个内部工具真正可调，不再返回 400。
- 门控只有一处：白名单、预算、超时、截断、证据的遗漏点消失；内部与外部
  工具共享同一套边界。
- schema 在 Go 侧只有一份。Python `AGENT_TOOLS_SCHEMA` 是后端收敛前的历史
  副本，随后端合一删除；本次不把它当作第二个执行来源。
- 证据可独立查询与断言；攻击链只保存攻击链。
- 测试资源可控：`tools` 包用假 provider/假 recorder，所有 fake 都有调用与
  记录上限；HTTP 集成测试用假 MCP provider + `scannertest` 假执行器，全程
  不启动真实工具或 node 子进程；真实的 stdio/HTTP MCP 传输只在 `mcpclient`
  的 E2E 测试里出现。`make test-go` 继续限制包并行、测试并行与总时长。

## 被否决的替代方案

- **在 `handleToolsCall` 里加一个 `switch name` 直接调用扫描/资产/报告**：
  内部工具仍然没有 schema 来源，智能体仍然绕过目录，门控继续分散。
- **保留 `mcpclient` 的预算与截断，另外给内部工具补一套**：
  两套策略必然漂移；统一放到调用器后，适配器只负责执行。
- **把智能体白名单留在 `runAgentWithWhitelist` 里判断**：
  白名单是权限边界，必须由调用器统一执行；调用方判断只是便利，不是保证。
- **证据继续写攻击链，只是换一个 id**：
  工具证据与攻击链的生命周期、查询维度与保留策略都不同，混存让两者都难
  查询；独立记录 + 独立查询端点才是可断言的。
- **直接删除 Python 的 schema 副本**：
  它属于后端收敛范围；在 Python 仍可运行前删除会让回滚路径失效。
