# LinkSec 对比 Strix / ARTEX：架构与整改路线（2026-11-30）

> 参照：[deislerkk/strix](https://github.com/deislerkk/strix)（Apache-2.0）与 [deislerkk/ARTEX](https://github.com/deislerkk/ARTEX)（AGPL-3.0）。
> 对比基线：LinkSec·AutoTest AI v3.8.0-beta.1。

## 一、三方概览

| 维度 | LinkSec（本项） | Strix | ARTEX |
|------|----------------|-------|-------|
| 定位 | 平台型授权渗透测试系统 | 开发者向 AI 渗透代理（找漏洞+自动修复） | 研究型自主渗透系统（百度 agent+ 挑战赛冠军） |
| 技术栈 | Flask + 单文件 HTML + SQLite | Python CLI（pip）+ Docker 沙箱 | Go 单体（内嵌 Next.js）+ PostgreSQL |
| 许可证 | Apache-2.0 | Apache-2.0 | **AGPL-3.0** |
| 入口形态 | Web 平台（80/5000，测试版 18080/15000） | CLI + 本地 Viewer + Cloud | Web 平台（:8787） |
| AI 内核 | 单次分析 + 4 工具 Agent 循环 | 多智能体（侦察/利用/后渗透分工） | planner/worker 事件驱动双图多 agent |
| 交付重心 | 治理面（RBAC/审批/审计/资产台账） | 漏洞验证与自动修复 | 探索过程与攻击链自主推进 |

## 二、架构优劣对比

**LinkSec 占优：**

1. **治理面最完整**：RBAC（三角色+职责分离+强制改密）、人机审批（一次性凭证回放）、审计留痕、单任务/单对话 Token 计量、私有部署源（SHA256+回滚）——三者中最完整，天然适合"平台化/商用化"。
2. **部署最简单**：无 Postgres、无编译，Kali 本机或 Docker 一条命令；测试版可同机共存。
3. **安全工程规范**：迭代标记、XSS/SSRF 修复、危险命令拦截、依赖升级、审计报告，工程化习惯好。

**LinkSec 落后（对照二者）：**

| 领域 | Strix | ARTEX | LinkSec 现状 |
|------|-------|-------|--------------|
| 多智能体 | Graph of Agents 分工协作 | planner 派意图 / worker 领意图 / 事件驱动闭环 | prompt 级编排（single/deep/plan-execute/supervisor），无真实多 agent |
| 漏洞验证 | **PoC 实打**（运行代码验证，非误报） | 证据留痕 + 复测 agent（已修复自动回写状态） | 扫描完即报告，`exploit_confirmed` 字段存在但无验证流程 |
| 动态测试 | Playwright 浏览器自动化 + Caido HTTP 拦截 | 流量录制 MITM 代理（CA 留痕） | 无浏览器、无代理、无流量录制 |
| API 测试 | OpenAPI/Swagger/Postman 合同驱动 | — | 无 |
| 代码审计 | SAST（静态+动态） | — | 无（审计报告建议过 Semgrep） |
| 数据模型 | 发现库（CVSS/OWASP 分类） | **双图**：资产图（全局去重真值）+探索图（意图/事实/漏洞血缘）+锚点覆盖度 | SQLite JSON 快照；资产/组件台账有雏形，无血缘与覆盖图 |
| 自主攻击链 | — | planner 共享 todolist 跨轮次稳定推进多步利用链 | 攻击链为手动记录，AI 不自主推进 |
| LLM 供应商 | 多 provider（GLM-5.3/DeepSeek/Kimi/GPT/Gemini/Claude） | Anthropic/OpenAI/可配 base_url | 仅 Claude（`anthropic` SDK） |
| 集成 | CI/CD（PR 扫描）、MCP 接入、Cloud | MCP（http/sse）、ScopeSentry 资产同步、一键更新+自动回滚 | 无 MCP、无 CI、有私有部署源更新 |
| 自动修复 | 一键 autofix（补丁+PR） | 复测闭环 | 无 |

## 三、功能缺失清单（按优先级）

### P0 — 架构基座（下 1-2 个版本必须补）

1. **LLM Provider 抽象层**：接入 GLM/DeepSeek/OpenAI/Kimi 等（用户已有 GLM Pro 套餐，这是硬需求）。方案：仿 Strix 的 provider 模型字符串（`provider/model`），后端加 `/api/settings` 的 llm_provider 配置，ai_analyst 走统一适配器。
2. **持久化升级**：SQLite JSON 快照 → PostgreSQL（或保留 SQLite 但数据模型重构），为双图/血缘查询铺路；同时解决多 Gunicorn worker 内存状态分裂问题（当前所有存储是进程内存）。
3. **持久任务队列**：扫描/Agent 任务目前是 daemon 线程，重启即丢。

### P1 — Agent 内核（对齐 ARTEX/Strix 的核心差距）

4. **真实 planner/worker 多 agent**：任务级 planner 循环（维护意图队列 + 共享 todolist）+ N 个 worker 并行执行。可先用 Flask 内线程/进程实现，不必一步到位 goroutine。
5. **工具面扩展**：交互式 Bash 工具（带审批门）、HTTP 请求工具（带流量留痕）、浏览器工具（Playwright，容器内跑）、MCP 客户端（连接外部 MCP server，工具命名空间化）。
6. **探索图数据模型**：意图/事实/发现血缘（`spawns/yields/proves`），攻击链模块升级为其可视化层；资产图在现有资产/组件台账上加"去重 key 程序计算 + 端点/服务层级"。

### P2 — 验证与修复闭环（对齐 Strix 的核心价值）

7. **PoC 验证**：高危发现自动执行验证脚本（在受控沙箱），结论三态"可复现/已修复/无法确认"回写漏洞状态。
8. **复测 agent**：修复后自动复测（对标 ARTEX retester）。
9. **自动修复建议**：AI 生成修复 patch（先做"建议+diff 展示"，PR 级 autofix 后置）。
10. **API 合同测试**：上传 OpenAPI/Swagger，按声明端点生成测试意图。
11. **SAST 集成**：Semgrep 跑代码目标，SARIF 入库（此前审计待办）。

### P3 — 集成与生态

12. CI/CD（GitHub Actions PR 扫描）、流量录制代理、ScopeSentry 类资产同步、合规报告模板（SOC2/ISO 报告模板）。

## 四、整改路线（建议版本规划）

| 版本 | 目标 | 核心内容 |
|------|------|---------|
| v3.9.0 | 基座补课 | LLM Provider 抽象（GLM 接入）、Postgres 迁移方案与数据模型 v2、任务持久化、`make release` 交付管线 |
| v4.0.0 | Agent 内核 | planner/worker 多 agent + 意图队列 + todolist、Bash/HTTP 工具 + 审批门、MCP 客户端 |
| v4.1.0 | 验证闭环 | PoC 验证、复测 agent、API 合同测试、SAST 集成 |
| v4.2.0 | 生态集成 | CI/CD、流量录制、资产同步、合规报告 |

每版沿用既有纪律：完整迭代 vX.Y.Z + demo + 手册附录 + tag/Release；UI-only 用 -UI<n>。

## 五、许可证风险提示（重要）

- **ARTEX 为 AGPL-3.0**：其代码（含 fork 内的所有源码）**不得**直接合并进 LinkSec（Apache-2.0）——AGPL 会要求整个派生作品以 AGPL 开源，与现许可冲突。**只能借鉴架构思想**（双图模型、planner/worker 事件驱动、意图生命周期），实现必须独立编写。
- **Strix 为 Apache-2.0**：借鉴/引用其代码需保留版权声明与 NOTICE；建议同样"学架构、写原创"。
- 若未来确需直接复用 AGPL 代码，必须先决策是否将 LinkSec 整体切换为 AGPL——不建议，会影响商用路线。
- 本次对比与整改均基于公开 README/文档层面的功能信息，未复制任何源码。

## 六、结论

LinkSec 与两个参照项目**不在同一竞争位**：Strix 强在"开发者工具 + 验证/修复"，ARTEX 强在"研究型自主推进"，LinkSec 强在"平台治理与工程交付"。最优策略不是追赶某一个，而是**以 LinkSec 治理面为基座，吸收 ARTEX 的双图/多 agent 骨架与 Strix 的验证/修复闭环**，走"可审计的自主渗透平台"路线——这也正是 CyberStrikeAI 闭源后市场的空白点。

立即要做的三件事：① GLM 等多供应商接入（用户在等）；② 数据层升级规划（Postgres + 双图雏形）；③ planner/worker 多 agent 设计文档（ADR）先行，避免 v4.0 返工。
