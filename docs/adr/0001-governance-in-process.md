# 0001. 治理决策与执行在同一进程内完成

- 状态：已接受
- 日期：2026-12-06
- 相关模块：`goserver/internal/gov`、`goserver/internal/httpapi`
- 后续：ADR-0005 已删除 Python 基线；本文中「Python 版保留为契约对照」仅为历史记录。

## 背景

v4.2.0 的高危操作门控由三个 HTTP 装饰器组成：能力开关（`converge`）、审批
（`approvalMW`）与危险命令检查（`dangerousCmd`）。审批通过后，服务端把原始
请求重新交给 `s.Handler()`，并用一个未校验的 `X-Approval-Exec` 请求头判断
「这是回放，不要再走审批」。由此产生三个结构性问题：

1. 任意 operator 只要带一个非空 `X-Approval-Exec` 头，就能绕过审批中心直接
   执行 C2 指令、WebShell、终端与技能包，与 PRODUCT.md 的「高风险能力不得
   绕过审批」直接冲突。
2. 治理规则散落在路由注册处，新增 handler 忘套装饰器就会出现未受治理的入口。
3. 回放经过完整的 HTTP 栈，审批单必须保存并重放请求，测试也必须起 HTTP；
   审批执行与真实请求共用同一套中间件，难以证明「只执行一次」。

## 决策

治理是一个进程内模块，而不是注册路由时要记得套上的装饰器：

- `gov.Decide(action, actor, input)` 是唯一决策函数，按「权限 → 能力开关 →
  危险命令 → 审批」顺序返回 `allow | pending | deny`。
- `gov.Governor.ExecuteApproved(actionID, input)` 在审批通过后直接调用领域执行器，
  不构造 HTTP 请求、不转发 token、不读取任何客户端请求头。边界裁决放行的
  普通请求走 `Execute`；它不会把仍需审批的动作悄悄放行。
- 受治理路由在 `gov.Router` 注册时绑定动作 ID；路由匹配与裁决在同一个
  `Gate` 中完成。`gov.Catalog` 是动作、权限、能力开关与审批要求的唯一事实
  来源。
- 审批单保存 `action_id`、路径参数与解码后的请求体；状态机为
  `pending → executing → executed | failed`，并发迁移由服务端审批锁串行化。
- 终端执行经 `gov.Runner` 接缝，生产实现带超时；测试注入假实现，绝不启动
  真实命令。

## 后果

- `X-Approval-Exec` 与 `exec_key` 不再是安全边界，审批回放路径被删除。
- 测试可以在不启动 HTTP 服务、不执行真实 shell 命令的情况下覆盖决策表、
  路由门控、审批状态机与执行器。
- 新增高危动作需要同时改三处：`gov.Catalog` 加一条数据、注册处 `Route`
  绑定动作 ID、如涉及审批则 `Register` 执行器。漏掉任何一处都会在启动时
  panic，而不是在运行时静默放行。
- Python 版的审批回放保留为契约对照，不参与 Go 后端的治理执行。

## 被否决的替代方案

- **继续使用带一次性 `exec_key` 的 HTTP 回放**：仍需要把审批执行送进完整
  HTTP 栈，且历史上 `exec_key` 只被生成、从未被校验；修复它要引入另一个
  状态存储与中间件顺序约束，复杂度高于直接调用领域函数。
- **仅校验 `X-Approval-Exec` 头的值**：只是把「空头」收紧为「匹配头」，
  审批与执行仍然分散，测试仍要起 HTTP。
