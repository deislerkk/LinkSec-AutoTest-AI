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
