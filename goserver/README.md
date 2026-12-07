# LinkSec·AutoTest AI — Go 后端

唯一执行后端。Python 基线实现已删除；对外路由与样例响应保存在仓库根目录的
`contract/`，由 `TestAPIContract` 防止漂移。

## 快速开始

```bash
cd goserver
go build -o linksec-go ./cmd/linksec
LINKSEC_GO_ADDR=127.0.0.1:15001 ./linksec-go
```

生产部署：`sudo bash deploy-go/install.sh`（单二进制 + systemd，无 venv/gunicorn）。

## 配置（环境变量）

| 变量 | 默认 | 说明 |
|------|------|------|
| LINKSEC_GO_ADDR | 127.0.0.1:15001 | 监听地址（Docker 生产为 0.0.0.0:5000，Ubuntu 测试为 127.0.0.1:15000） |
| LINKSEC_PG_DSN | 空 | **存在则使用 Postgres**，否则 SQLite（`LINKSEC_DB` 路径） |
| LINKSEC_DB | ./data/linksec-go.db | SQLite 文件；可导入旧版 linksec.db，正常关闭后写回兼容快照 |
| LINKSEC_SECRET | 自动生成并持久化 | token 签名密钥 |
| LINKSEC_FLUSH_MS | 1000 | 后台脏记录落盘间隔（毫秒）；0 关闭后台落盘，请求结束仍会 flush |
| LLM_PROVIDER / LLM_MODEL / LLM_API_KEY / LLM_BASE_URL / LLM_THINKING | — | LLM 供应商配置；未配置时 mock |

## 结构

```
goserver/
├── cmd/linksec/          入口（信号处理/优雅退出）
└── internal/
    ├── config/           环境配置
    ├── store/            记录写入接缝：SQLite / Postgres（pgx）两个适配器 + 旧快照导入/压缩
    ├── state/            状态模块：内存记录、脏集合、请求结束/定时器 flush
    ├── records/          记录集合：CRUD / 字段策略 / 校验 / 审计 / 原子读改写
    ├── model/            核心数据结构（User/Role/Scan/Vuln…）
    ├── rbac/             无状态签名 token / scrypt / 权限目录 / 角色 CRUD / gate 中间件
    ├── scanner/          扫描引擎（5 配置 8 阶段，v3.12 语义：tools_used/skipped/warnings/failed）
    ├── tools/            工具目录 + 调用器：schema 唯一来源、统一门控/预算/超时/截断/证据
    ├── ai/               模型分析模块：Provider 接缝（OpenAI 兼容 / Mock）、Ledger 用量记账、有界智能体循环
    ├── mcpclient/        外部 MCP 传输适配器（实现 tools.Provider，不持有工具策略）
    ├── report/           报告导出（md/html/docx(最小 OOXML)/pdf(图片式+系统 CJK 字体)）
    ├── contract/         契约夹具加载/比对（路由 + 样例响应）
    └── httpapi/          路由与状态装配（136 条 API 路由）
```

## 持久化语义（记录粒度写穿）

运行时状态以 `(unit, key)` 记录为单位写入：handler 通过记录集合改内存并标记
脏记录，请求结束统一 `Flush`；扫描等后台路径由 `LINKSEC_FLUSH_MS` 定时器
落盘。扫描元数据与扫描日志分属 `scans` / `scan_logs` 两个单元，日志按
`scanID/序号` 逐条记录追加；改知识、用户或设置不会重写扫描日志。

SQLite/Postgres 的 `store.Backend` 只暴露 `Units / All / Put / Delete / Close`。
旧版 `kv` 单元快照在启动时导入 `records` 表，正常关闭时压缩回 `kv` 快照，因此
旧库可以直接启动；旧读取方在 Go 进程干净退出后仍能读到最新快照。

## 记录集合（records.Collection）

15 类业务记录（项目、攻击链、知识、技能、任务、通知、审批、C2、WebShell、
资产、组件、机器人、智能体、审计作业、Token 台账）共用 `internal/records`
一个深模块：

```go
col.Create(in)          // 分配/校验键、默认值、审计
col.Get(key)
col.Update(key, patch)  // 字段白名单 + 保留字段 + 校验 + 审计
col.Mutate(key, fn)     // 集合锁内的原子读改写（状态机、追加子记录、链接）
col.Delete(key)
col.Save(rec)           // 派生记录 upsert（扫描派生攻击链、内置模板）
col.List()
```

领域差异只写在 `httpapi.collections` 的 `records.Spec` 里：键策略、可写字段、
创建默认值、不变量、审计事件与文案。`recordOps` 是唯一的 GET/PUT/DELETE
适配器；`writeRecordError` 把 `ErrNotFound` / `ErrConflict` / `ErrInvalid`
映射为 404 / 400。`state.Unit` 不在任何 handler 里出现。

## 工具目录与调用器

`internal/tools` 是工具层的深模块：`Catalog` 是工具 schema 的唯一来源（内部工具
在 `httpapi.registerInternalTools` 注册，外部 MCP 工具经 `mcpclient.Manager`
作为 `Provider` 并入同一目录），`Invoker.Call` 是唯一执行入口，统一施加智能体
白名单、会话预算（内部 + 外部合计）、内部工具超时、参数上限、结果截断与证据。
`GET /api/tools` 列目录，`POST /api/tools/call` 调工具，`GET /api/tools/evidence`
查证据；证据是独立的 `tool_evidence` 记录，不再写入攻击链。

## AI 分析与 Token 台账

`internal/ai` 是 AI 路径的深模块：`Provider` 是模型供应商接缝（OpenAI 兼容
HTTP 与显式 Mock 两个适配器），`Analyzer` 拥有提示词边界、错误分类与用量
记账，`Agent` 是确定性的有界工具循环（经 `Tools` 接缝调用 `tools.Invoker`）。

- **失败可区分**：未配置 / 超时 / HTTP 状态 / 解析失败 / 空回复是不同类别，
  HTTP 映射为 503 / 504 / 502 / 400，响应带 `error_kind`；不再有
  `("", nil)` 式静默回退。
- **用量诚实**：台账记录只由分析模块写入，`model`、三个 token 数、
  `estimated` 与 `calls` 都来自供应商响应；无 Key 时 mock 适配器按字符数估算
  并标记 `estimated=true`。报告生成本地渲染（`model="local"`），不写台账。
- **循环有界**：`iterations` 是真实执行轮数，`max_iters` 默认 4、硬上限 8；
  工具失败或被门控即停，白名单是计划边界。

测试注入假 Provider / 假 Doer / 假工具，不联网、不 sleep、不启动真实扫描。

## API 契约与测试

`contract/` 保存两份数据：`legacy-python-routes.json`（删除前基线）与
`api-contract.json`（当前路由 + 空状态样例响应）。`TestAPIContract` 用内存
存储与假扫描引擎装配服务，断言旧路由全部被覆盖、当前路由与夹具一致、样例
响应不漂移。

```bash
make test-go    # 只校验，资源受限（-p 2 -parallel 2 / GOMAXPROCS=2 / 768MiB / 120s）
make contract   # 重新生成 api-contract.json
```

测试一律走 `make test`：它限制包并行、测试并行、Go 线程数、堆上限与总时长；
直接 `go test ./...` 会按机器全部核心与内存跑包，容易把开发机拖死。

## 其他说明

1. **收敛守卫顺序**：终端/C2/WebShell 关闭时直接 403，不生成审批单。
2. **PDF 中文渲染**：图片式 PDF，运行时发现系统 CJK 字体（Noto Sans CJK / 文泉驿等，含 TTC 首字体提取）；无字体时以 ASCII 占位渲染（仍为有效 PDF）。安装 fonts-noto-cjk 即获完整中文。
3. **AI 分析**：无 Key 时使用显式 mock 适配器（关键词模板，用量标记估算）；配置 `LLM_API_KEY` 后走 OpenAI 兼容接口，失败按类别映射 503/504/502，不再静默回退。报告是本地模板渲染，不产生模型用量。
