# 0007. AI 分析与 Token 台账：一个分析模块、一个供应商接缝、一条用量来源

- 状态：已接受
- 日期：2026-12-07
- 相关模块：`goserver/internal/ai`、`goserver/internal/httpapi`
- 相关决策：ADR-0004（工具目录与调用器）、ADR-0006（记录集合）
- 来源：架构评审 #7「AI 分析与 Token 台账：失败被吞掉，用量被编出来」

## 背景

AI 路径由 `httpapi/llm.go`、`httpapi/ai.go`、`httpapi/agents.go` 各写一半，
每个调用方都要自己回答同一组问题，而且答案不一致：

1. **失败被吞掉**：`llmChat` 的接口是 `(string, map[string]any)`，未配置 Key、
   连接失败、供应商 4xx/5xx、空正文全部返回 `("", nil)`。调用方只能靠
   「文本为空」猜发生了什么：
   - `/api/ai/analyze` 回退到关键词 mock，HTTP 200；
   - `/api/ai/orchestrate` 的 single/deep 回退到模板，HTTP 200；
   - 「思考过程耗尽输出预算」被塞进 usage map 的 `error` 字段，只有 analyze
     一处解析它。
2. **用量被编出来**：`POST /api/ai/report/{scan_id}` 只做本地 Markdown 渲染，
   却写死 `234 / 1993` token 并落台账；`handleAIAgent` 声称
   `usage.estimated=true` 但三个数字都是 0；mock 分析的 170/199 是常量，
   看起来像供应商计量。
3. **台账与调用脱钩**：`recordToken` 由 handler 调用，数字由 handler 传参。
   同一份「分析」在 analyze 与 chain-analyze 两处各拼一遍；report 路径干脆
   编一份。`estimated` 标记没有落库，聚合视图也无法区分实测与估算。
4. **「循环」名不符实**：`/api/ai/agent` 在 HTTP 请求里同步跑一次 nmap，
   返回 `iterations: 1`；智能体运行的「工具循环」是两条 if，失败后仍继续
   下一步。
5. **测试面不可注入**：测试只能靠清空 `LLM_*` 环境变量避开网络；没有
   Provider 接缝，超时/空回复/HTTP 错误无法在测试里稳定复现。

## 决策

### 一个分析模块：`ai.Analyzer`

`internal/ai` 拥有一次分析的全部政策，对外只有两个方法：

```
Analyze(ctx, Task) (Result, error)       // 一次调用
AnalyzeDeep(ctx, Task) (Result, error)   // 分析与复核两轮，用量相加
```

`Task` 带台账维度（`Scope / ScopeID / Title / Note`）、提示词与输出预算；
`Result` 带正文、复核正文、模型与 `Usage`。模块内部负责：

- **提示词边界**：空提示词与超过 64KB 的提示词在调用供应商前拒绝；
- **错误分类**：`ErrNotConfigured / ErrTransport / ErrTimeout / ErrHTTPStatus /
  ErrBadResponse / ErrEmptyReply / ErrEmptyPrompt / ErrPromptTooLarge`，
  调用方用 `errors.Is` 判定、用 `ai.Kind` 取稳定标识；
- **用量记账**：每个成功返回的供应商响应写一条台账记录，`Usage` 与 `Model`
  原样来自供应商；失败不写（没有用量可记），深度模式第二轮失败时第一轮的
  真实用量仍然落账。

### 一个供应商接缝：`ai.Provider`

```
Chat(ctx, Request) (Response, error)
Model() string
```

两个适配器：

- `openAI`：OpenAI 兼容 `/chat/completions`。HTTP 通过 `Doer` 接缝注入，
  生产是带 120s 超时的 `*http.Client`，测试用假实现；响应体上限 4MB。
- `Mock`：没有 Key / BaseURL 时装配。输出确定性的关键词分析，模型名是
  `"mock"`，用量按字符数估算且 `Estimated=true`。

`New(Config)` 只做选择，不做 I/O。配置由 `ConfigFromEnv` 用环境变量补齐
（设置优先），因此设置页改 Key / 模型后下一次分析立即生效；适配器本身无状态。

### 一条用量来源：台账只接受模块给出的 `Entry`

`ai.Ledger` 接缝只有一个方法 `Record(Entry)`；`httpapi` 的 `aiLedger` 是唯一
适配器，把 `Entry.Usage` 原样写入 `token_records`，不重新计算。台账记录新增：

- `estimated`：估算还是供应商计量；
- `calls`：产生这些用量的模型调用次数。

`/api/ai/tokens` 聚合时 `estimated` 取并集（混合来源不会被当成实测），
`calls` 求和。

### 报告不再伪装成模型计量

`POST /api/ai/report/{scan_id}` 是本地确定性 Markdown 渲染：响应
`model="local"`、用量为零且 `estimated=false`，并且**不写 Token 台账**。
如果将来要让模型润色报告，应调用 `Analyzer` 并让模块记账，而不是在 handler
里填常量。

### 智能体循环：有界、观察驱动、工具经 `Tools` 接缝

`ai.Agent.Run(ctx, Goal)` 是确定性循环：扫描 →（未失败且要求报告时）生成
报告。工具经 `Tools` 接缝执行，生产适配器把调用交给 `tools.Invoker`（门控、
预算、超时、截断、证据只有一份实现），测试注入假工具。

- 轮数上限：调用方 `max_iters`（默认 4，硬上限 8）；
- 停止条件：`done / tool_failed / max_iterations / canceled / no_plan`；
  工具失败或被门控即停，不继续后续步骤；
- 白名单是计划边界：未放行的工具不会排进计划，避免注定被门控的空调用；
- 结论由真实调用结果生成，`iterations` 是真实执行轮数；没有模型调用时
  `Usage` 为零且 `estimated=false`。

`/api/ai/agent` 与 `/api/agents/{aid}/run` 共用这个循环。

### HTTP 映射

`httpapi.writeAIError` 是唯一的 AI 错误映射：

| 类别 | 状态码 |
|------|--------|
| `ErrNotConfigured` | 503 |
| `ErrTimeout` | 504 |
| `ErrEmptyPrompt` / `ErrPromptTooLarge` | 400 |
| 其它供应商失败（HTTP/解析/空回复/传输） | 502 |

响应同时带 `error_kind`（`not_configured / timeout / empty_reply /
http_status / bad_response / transport`），前端不必解析中文错误文案。

## 后果

- 行为变化：
  - `/api/ai/report` 的 `model` 从 `"mock"` 变为 `"local"`，用量归零，台账
    不再新增记录；
  - `/api/ai/orchestrate` 的 plan-execute / supervisor 从「模型名是 mock、
    文本是模板」变为「每个阶段/专家一次真实调用」；无 Key 时仍是 mock 文本，
    但用量按调用条数估算并落账；
  - `/api/ai/agent` 默认执行扫描 → 报告两步，`iterations=2`；
    `max_iters` 真正生效；工具失败后不再继续下一步；
  - 未配置 Key 时不再出现 `("", nil)` 的静默回退；mock 是显式适配器，
    响应与台账都带 `estimated=true` 与 `model="mock"`。
- 测试可在无网络条件下覆盖三种失败模式（未配置 / 超时 / 空回复）与实测
  用量：`internal/ai` 注入假 `Provider` / 假 `Doer` / 假 `Tools`，全部为内存
  对象，无 sleep、无真实扫描、无外部 LLM；`httpapi` 用假供应商断言状态码、
  `error_kind` 与台账内容。
- 资源边界：单次模型调用 120s 超时、响应体 4MB、提示词 64KB、智能体循环
  最多 8 轮；`make test` 继续用 `-p 2 -parallel 2`、`GOMAXPROCS=2`、
  `GOMEMLIMIT=768MiB`、120s 总超时。

## 被否决的替代方案

- **保留 `llmChat`，用哨兵错误替代空字符串**：仍是一个裸函数，没有供应商
  接缝，mock 分支留在调用方，用量仍由 handler 填；失败模式只能靠出参 map
  传递。
- **在 handler 里记账、只把分析文本交给模块**：台账数字与真实调用仍可能
  漂移；`estimated` 标记也不会自然落库。
- **启动时选定供应商**：评审建议的形态，但本项目的 LLM 设置可在设置页热更新；
  启动时冻结会让「填完 Key 立刻可用」失效。改为每次分析按当前配置选择无状态
  适配器，接缝本身不变。
- **让 Mock 也驱动 ReAct 工具循环**：mock 文本无法产出可信的结构化决策，
  循环会变成「按脚本演戏」。当前循环是确定性计划 + 观察驱动的停止条件，
  语义诚实且可测；LLM 规划器是另一个决策，需要先有结构化输出契约与预算。
- **为报告保留旧 token 常量以兼容前端**：PRODUCT.md 明确禁止把伪实现表述为
  真实能力；前端只展示 `usage` 字段，零用量与 `model="local"` 不需要改组件。
- **同时接 Anthropic 原生协议**：本次只保留 OpenAI 兼容适配器（与旧实现的
  实际能力一致），避免在用量语义尚未统一时再引入第二套协议；新增协议应是
  同一个 `Provider` 接缝下的第三个适配器。
