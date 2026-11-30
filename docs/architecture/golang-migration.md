# LinkSec·AutoTest AI 后端 Go 化改造评估（v3.14.0 基线）

> 评估日期：2026-11-30 ｜ 基线：v3.14.0（提交 1456cc6）
> 目的：量化「后端 Python → Go」的工程量与周期，给出分期方案与风险清单，供决策参考。

## 一、现状盘点（实测数据）

| 项 | 数量 | 说明 |
|---|---|---|
| 后端代码 | 5,418 行 / 16 文件 | 见下方模块分布 |
| API 路由 | 114 个 | app.py 48 + ext_v3.py 66 |
| 存储单元 | 15 个 | SQLite JSON 快照（storage.py 105 行） |
| Python 依赖 | 6 个 | flask / flask-cors / anthropic / gunicorn / python-docx / reportlab |
| 前端 | 3,153 行单文件 HTML/JS | **改造期间零改动**（API 契约不变是验收标准） |
| 部署资产 | install-test.sh + systemd + Nginx + Docker 栈 | 需同步调整（简化） |
| 可复用 Go 资产 | ocr-agent（约 1,400 行） | llm 客户端 / planner / handler 模式可直接并入 |

模块分布（行数）：

```
scanner.py 1024   ext_v3.py 1109   app.py 708    ai_analyst.py 509
rbac.py 326       code_audit.py 258 assets.py 236 llm_providers.py 211
agents.py 177     components.py 176 bots.py 160  tools_center.py 120
report_export.py 116  storage.py 105  approvals.py 97  token_usage.py 86
```

## 二、Go 技术选型映射

| Python 现状 | Go 方案 | 备注 |
|---|---|---|
| Flask 路由（114 个） | 标准库 net/http（Go ≥1.22 方法路由 `mux.HandleFunc("POST /api/x")`） | 零第三方；ocr-agent 已示范同款写法 |
| gunicorn 多进程 | 单二进制 + goroutine 并发 | 天然解决 KB-01 类会话分裂与状态共享问题 |
| SQLite JSON 快照（storage.py） | `modernc.org/sqlite`（纯 Go 无 CGO）或 mattn/go-sqlite3；**建议直接上 Postgres（v4.0 计划合并）** | 与 postgres-migration.md 联动，避免二次换存储层 |
| itsdangerous 签名 token | 自实现 HMAC-SHA256 签名（约 80 行）或 golang-jwt | v3.12 无状态方案直接平移 |
| scrypt | golang.org/x/crypto/scrypt | 标准库生态 |
| anthropic SDK | anthropic-go 或自写 HTTP（约 200 行） | 工具调用协议需自适配 |
| openai_compatible 多供应商 | **复用 ocr-agent 的 llm 客户端**（已支持 DeepSeek/Qwen/GLM/Ollama） | 省约 1 周 |
| subprocess 工具编排（scanner.py） | os/exec + context 超时 + errgroup 有界并发 | Go 优势区：并发扫描、中止（context cancel）更干净 |
| python-docx / reportlab（报告导出） | ⚠️ Go 生态短板（见风险 R1） | go-docx 不成熟；pdf 可用 gofpdf/自研图片式 PDF |
| 前端 | **零改动** | 单文件 HTML 通过 Nginx 反向代理，与后端语言无关 |

## 三、工作量估算

Go 代码量约为 Python 的 1.2–1.3 倍（显式错误处理），预计 **6,500–7,000 行 Go（含测试）**。按模块拆：

| 阶段 | 内容 | 工作量 | 依据 |
|---|---|---|---|
| P0 核心闭环 | 框架层（路由/中间件/审计）+ storage + RBAC + scanner 引擎 + 核心路由（健康/扫描/漏洞/设置/报告，约 35 路由）+ 前端联调 | 2–3 周 | scanner 是最大单模块（1,024 行），但 os/exec 直译顺畅 |
| P1 全量对齐 | 剩余 79 路由：资产/组件/审批/机器人/知识/技能/任务/攻击链/C2/WS/终端/Token/智能体/工具巡检/源码审计/AI 编排 | 3–4 周 | 业务逻辑直译；ocr-agent 复用省约 1 周 |
| P2 验收闭环 | 114 路由接口契约回归 + 10 项部署验收 + WorkBuddy 真实环境复测 + 手册/部署资产更新 | 1–2 周 | 前端零改动，验收即「同契约、同响应」 |
| **合计（单人，AI 辅助）** | | **6–9 周** | 按 300–500 行/天（GLM 辅助迭代节奏实测值） |
| 2–3 人团队 | | 3–4 周 | 按模块并行（scanner/storage 与扩展模块可拆分） |

对照现有「1 天 1 迭代」节奏（GLM Pro，每版本约 900–2,800 积分）：约需 **30–45 个迭代日**，积分预算约 3–12 万，周 6 万额度下需 1–2 周额度轮换，不影响。

## 四、关键风险

- **R1 报告导出生态（最高风险）**：Go 没有 python-docx / reportlab 同级别的成熟库。方案：① PDF 沿用 demo 已验证的「canvas→JPEG→图片式 PDF」思路在 Go 侧实现（中文无字体坑）；② docx 用 go-docx（基础版式够用）或 `unioffice`（商业许可需评估）；③ 兜底方案：报告导出保留独立 Python 微服务（gRPC/HTTP 内调），风险最低但违背单二进制目标。**建议 ①+②，验收时以「docx 可打开、PDF 中文不乱码」为准。**
- **R2 存储层双迁风险**：v4.0 已规划 Postgres 迁移。若 Go 化先行且仍用 SQLite，会换两次存储层。**建议 Go 化与 Postgres 迁移合并为同一里程碑**，storage 抽象一次到位。
- **R3 兼容性回归面**：114 路由 + 前端 3,153 行 JS 深度耦合（字段名/状态机/failed/completed_with_warnings 等 v3.12 语义）。必须建立接口契约测试（golden fixture），否则 P2 阶段会返工。
- **R4 审批/并发语义**：审批门、token 台账、扫描中止（_stop/_proc）等隐含状态机需逐一平移，Go 侧并发模型变化可能暴露旧实现的隐式依赖。
- **R5 人工依赖**：ocrmodels、NSE/nuclei 输出解析、nikto CSV 解析的边界样例需保留 Python 版本作为对照基准（差分测试）。

## 五、结论与建议

1. **总体判断**：工程量中等偏上（5,418 行 → 约 7,000 行 Go），**单人 AI 辅助 6–9 周，小团队 3–4 周**；前端零改动是最大节省，ocr-agent 复用与 v4.0 Postgres 合并是最大提速点。
2. **推荐路径：分层渐进，不做大爆炸**——先 P0 核心闭环（可独立验证），再 P1 全量对齐，P2 用 WorkBuddy 验证循环收口；全程 Python 版保持可运行作为对照基准。
3. **两个前置决策**：① 报告导出选型（自研图片式 PDF + go-docx，还是保留 Python 微服务）；② 是否与 Postgres 迁移合并里程碑（推荐合并，总周期约 +1 周但省一次换层）。
4. **收益**：单二进制部署（去掉 venv/gunicorn）、并发与状态管理更稳（KB-01 类问题结构性消除）、与 ocr-agent 技术栈统一、内存占用与启动速度显著改善。
