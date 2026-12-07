# 0005. Go 单一执行后端与 API 契约夹具

- 状态：已接受
- 日期：2026-12-07
- 相关模块：`goserver/`、`contract/`、`docs/adr/0004-tool-catalog-and-invoker.md`
- 相关决策：ADR-0004（工具目录与调用器）

## 背景

v4.0 把后端移植到 Go，但 Python/Flask 基线仍保留为“契约对照与回滚”。

两套实现意味着同一套领域规则有两份代码，而且已经分叉：

1. **治理规则**：Python 用 `shlex` 解析命令后匹配 20 余个基名黑名单；Go 侧
   则是另一套子串规则。任何一侧的加固都不能保证另一侧。
2. **漏洞状态机与攻击链**：Python 强制校验状态并落库；Go 早期版本算出
   `flow` 后丢弃。两边对“什么算已验证”回答不同。
3. **工具 schema**：Python `AGENT_TOOLS_SCHEMA` 与 Go `internalToolSchemas`
   各一份，字段与描述已经漂移；ADR-0004 明确把这批副本列为“后端收敛前的
   历史副本”。
4. **部署与测试**：Docker、Ubuntu 安装脚本、`.env.example` 与手工部署文档
   都按 Python 运行时分叉；测试要么为两套行为各写一套断言，要么只覆盖其中
   一套。

这不是“重构偏好”。PRODUCT.md 的硬约束是“能力标签必须诚实”“高风险能力
默认关闭并受门控”；两份实现无法保证两条约束同时成立。

## 决策

只保留一个可执行后端：

- **执行后端**：`goserver/`。扫描、治理、攻击链、资产台账、工具目录、
  RBAC、报告与持久化都只在这里实现。
- **契约夹具**：`contract/legacy-python-routes.json` 保存删除前的 Python
  路由清单（method + path）；`contract/api-contract.json` 保存当前 Go 路由表
  （含治理动作）与空状态样例响应。两者都是数据，没有 handler、存储或领域
  规则。
- **契约闸门**：`internal/contract` 加载夹具，`httpapi.TestAPIContract`
  从正在装配的 `Server.Routes()` 与真实 handler 读取实际值并比对：
  - 旧版每条 method + path 必须仍被 Go 路由覆盖；
  - 当前路由（含 `Governed` / `Action`）必须与夹具一致；
  - 样例响应的状态码、Content-Type 与响应体一致（时间戳等非契约字段按
    `ignore_keys` 剔除）。
  使用内存存储与 `scannertest` 假引擎，不监听端口、不启动真实工具、不调用
  真实 LLM。
- **缺口先补齐**：删除 Python 前先补上三条仍只在 Python 的路由：
  `POST /api/chains/{cid}/ai-analyze`、`PUT /api/auth/password`、
  `PUT /api/users/{username}`；后者由 `rbac.UpdateUser` 承载，与创建/删除
  共用同一份角色与状态校验。
- **删除 Python**：`backend/` 整个删除；Docker、Ubuntu 安装脚本、`.env.example`
  与部署文档改为只构建/运行 Go 二进制。旧 SQLite `kv` 快照仍由
  `store` 适配器在启动时导入，正常退出时压回兼容快照。

## 后果

- **删除测试通过**：删掉一份实现后，复杂度集中在 Go 侧，而不是被搬到
  `contract/`。夹具只描述对外承诺，新增领域规则仍然只有一处要改。
- **一处加固，两处受益**：治理规则、危险命令、工具白名单、漏洞状态机只有
  一份；不存在“另一侧没修”的路径。
- **测试规模减半**：不再维护两套行为断言；契约测试只断言 API 表面，领域
  行为由 Go 包自己的表驱动测试覆盖。
- **部署选型收敛**：单二进制、单 Docker 镜像、单 systemd 服务；不再需要
  venv、gunicorn、Flask 依赖和 Python/Go 端口协调。
- **前端与外部调用方仍有稳定承诺**：路线与响应漂移会在 `TestAPIContract`
  失败，而不是等前端运行时才发现。
- **代价**：契约夹具需要在 API 变更时显式更新（`make contract`），并与实现
  一起审阅；`contract/api-contract.json` 的 `generated_at` 每次生成会变化。
- **回滚路径改变**：不再能通过启动 Python 后端回滚。回滚依赖版本化二进制与
  数据库兼容快照；旧 `kv` 快照仍可被 Go 读取。

## 被否决的替代方案

- **保留 Python 作为“只读契约服务”继续运行**：仍然需要 Python 运行时、
  依赖与部署脚本，且“只读”没有编译期保证；领域实现迟早会再长回来。
- **把 Python 路由表与响应样例留在 `backend/` 而不删除实现**：
  目录仍在，依赖与部署路径仍会被误用；夹具应只包含数据。
- **手写 `contract/api-contract.json`**：手写副本必然漂移；夹具由测试从真实
  handler 生成，默认测试只校验、不写文件。
- **用源码静态分析代替路由表枚举**：静态分析无法知道注册顺序、治理动作绑定
  与运行时中间件；`gov.Router.Routes()` 是正在服务的同一张表。
- **只保留 Go，不保留任何旧路由清单**：删除时无法证明“没有丢路由”；旧清单
  是一次性迁移证据，也是前端兼容性的最低承诺。
