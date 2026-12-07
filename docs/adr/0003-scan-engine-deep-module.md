# 0003. 扫描引擎：两个方法、四个内部模块、一个工具执行接缝

- 状态：已接受
- 日期：2026-12-07
- 相关模块：`goserver/internal/scanner`、`goserver/internal/httpapi`

## 背景

扫描引擎最初是 Python `scanner.py` 的逐行移植，一个 `Engine` 同时承担六件事：
编排、命令执行、四种输出解析、漏洞仓库、评分与状态判定。由此产生四个问题：

1. **所有权不清**：`GetScan` 返回共享 `*model.Scan`，扫描 goroutine 无锁追加
   日志/阶段/主机，handler 同时序列化同一个对象；`addVuln` 在 goroutine 里
   无锁自增 `nextID` 并写 `vulns` map。SSE 与扫描并发时既可能 race，也可能
   产生重复漏洞 ID。
2. **解析不可测**：解析函数直接读写 `*model.Scan` 和 `/tmp` 文件，测试要覆盖
   解析就必须先跑一次真实 nmap。整个 `scanner` 包没有测试；一旦给扫描加测试，
   `RunScan` 会启动 nmap/hydra（hydra 还会读 rockyou 字典），测试机会被拖死。
3. **阶段策略散落**：跳过、警告、`failed` / `completed_with_warnings` 的判定
   分散在各阶段与 `RunScan` 末尾；阶段状态还被写进循环变量副本，永远停在
   `running`。
4. **工具探测有两套事实来源**：包级 `init()` 里的 `Tools` map 与
   `httpapi.toolAvailable` 各探测一次；版本探测没有超时，挂住的工具会卡住
   `/api/tools/status`；装完工具必须重启进程才生效。

ADR-0002 已经把「扫描日志」变成独立记录，本 ADR 决定扫描引擎内部的形状。

## 决策

扫描引擎是一个深模块：接口窄，实现集中在四个内部模块里。

- **对外接口**：`Start(req) *Run` 启动一次扫描，`Snapshot(id) (model.Scan, bool)`
  取值拷贝视图。列表、中止、漏洞登记是 HTTP 契约需要的少量方法，但都不暴露
  共享指针。需要同步结果的调用方用 `Run.Wait(ctx)`。
- **所有权**：引擎持有 `map[id]*scanState` 与一把锁；所有写入先取锁，读出时
  深拷贝（切片与端口都复制）。`Recorder` 在锁外调用，状态模块的写穿策略不变
  （ADR-0002）。外部对快照的任何修改都不会回到引擎。
- **中止 = 取消 ctx**：`Stop` 取消扫描的 context，`OSExecutor` 用
  `exec.CommandContext` 直接杀掉工具进程；不再用「阶段之间检查 bool」。
  `Shutdown(ctx)` 在服务关闭时取消并等待运行中的扫描，避免存储关闭后仍有写入。
- **编排**：`Profiles` 只描述阶段序列与 nmap 参数；`stageTable` 是
  阶段 ID → 实现的表，编排循环不 switch。`ResolveStatus(StatusInput)` 是纯函数，
  把「含工具阶段数 / 实际工具数 / 警告数」映射到扫描终态（表驱动测试）。
- **工具执行接缝**：`Executor.Run(ctx, Command) Output`。生产实现 `OSExecutor`
  带超时与 `WaitDelay`；两个适配器（真实 + `scanner/scannertest` 的假实现）
  说明接缝是真实的，不是假设。
- **解析是纯函数**：解析器只把 XML/文本转成 `[]Finding` 或 `[]model.Host`，
  不读全局、不写扫描记录、不落盘。nmap 一律 `-oX -` /
  `-oG -` 输出到 stdout，不再写 `/tmp` 临时文件。
- **工具探针是唯一事实来源**：`Toolbox` 同时服务扫描阶段与 `/api/tools/*`。
  `Path` 只做 LookPath；`Probe` 的版本探测有 2s 超时并缓存；`Refresh`
  重新探测 PATH，路径变化的工具才重新探测版本。
- **漏洞登记**：分配 ID、入库、关联扫描与风险评分集中在一把锁内；漏洞状态机
  （`detected` / `confirmed` / `exploited` / `remediated`）与漏洞记录同居引擎，
  handler 只把错误映射成 HTTP 码。
- **测试策略**：解析用 XML/文本 fixture；编排用 `scannertest` 假执行器与假
  工具探针，全程不产生真实进程。测试自带资源阀门：假执行器有调用上限、假
  recorder 有记录上限、等待都有超时；`make test-go` 再限制包并行、测试并行与
  总时长。竞态测试（并发快照、并发扫描）在 `-race` 下可复现。

## 后果

- 扫描测试不需要安装 nmap/nikto/hydra，也不会因为真实扫描拖住机器；
  解析、阶段策略、终态判定、ID 分配都有直接测试。
- 并发快照与写入不再共享可变对象；漏洞 ID 由单一把锁分配，不会重复。
- 工具巡检与扫描阶段使用同一份工具事实；装完工具 `Refresh` 即生效。
- 阶段结局可枚举：新增阶段只加一行表项与一个纯函数，无需改编排循环。
- 解析对 `-p-` 的 closed 端口做过滤，扫描记录只保留开放端口；这既是体积
  控制，也避免 JSON 与持久化被上万条无效端口撑大。
- 代价：快照是深拷贝，SSE 每 500ms 一次的成本与扫描大小成正比；扫描状态
  仍在内存里（与之前一致），启动装载与关闭压缩的 O(总状态) 代价不变。

## 被否决的替代方案

- **保留 `GetScan` 返回指针，只在 handler 序列化时加一把锁**：读方仍然拿到
  可写对象，锁必须贯穿序列化，所有权问题没有解决。
- **让测试把假工具塞进 PATH**：测试依赖进程与 shell 行为，仍然启动真实进程，
  无法稳定模拟超时、缺失与异常输出。
- **解析函数继续直接改 `*model.Scan`**：解析测试仍要构造整个扫描状态，
  「文本 → findings」无法单独断言。
- **只用一个 `Execute(ctx, cmdline) string` 接缝**：所有工具输出都是字符串，
  必须靠字符串猜工具；按工具分发的 `Command` 让日志、超时与失败分类更明确。
- **把阶段策略留在各阶段末尾**：跳过/警告/失败的组合无法表驱动断言，新增
  阶段容易绕过终态门槛。
