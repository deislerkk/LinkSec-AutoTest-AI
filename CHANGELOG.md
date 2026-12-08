# LinkSec·AutoTest AI — 迭代记录（CHANGELOG）

## 版本标记约定

| 标记形式 | 含义 | 示例 |
|----------|------|------|
| `vX.Y.Z` | **完整迭代**：涉及后端接口 / 功能逻辑 / 部署方式 / 文档的变更 | v3.3.0 |
| `vX.Y.Z-UI<n>` | **纯 UI / 前端界面迭代**：仅界面、演示页、样式调整，不改变后端接口与部署方式（特殊标记号） | v3.3.0-UI1、v3.3.0-UI2 |

规则：

1. 每次迭代必须在本文档追加一条记录（日期、标记号、变更范围、变更摘要）。
2. 纯 UI / 前端迭代一律使用 `-UI<n>` 后缀，`<n>` 从 1 递增，不占用主版本号。
3. 交付文件名同步携带标记号，例如 `产品_v3.3.0-UI1_功能演示demo.html`。
4. 页面内 logo / 关于 / 平台信息处同步显示当前标记号。
5. **README 顶部「当前版本」行随每次迭代（含 UI 迭代）同步更新**，保证 GitHub 仓库首页可见最新标记。

---

## 迭代记录

### v4.5.1（2026-12-08）· 完整迭代 ✅（发布自查与推送）

- 变更范围：版本标记 + 文档
- 内容：
  1. **交付前自测（全绿留证）**：`go vet` 0 告警；全量单测 PASS（agentloop/governance/httpapi/mcpclient/methodology/scanner）；前端 JS 语法检查通过；Python py_compile 通过；后端冒烟（健康/登录/agent mock 循环 3 轮 2 次工具调用/方法论 13+3 智能体/伪造 `X-Approval-Exec` 头仍被门控拒绝）
  2. **版本标记推进**：health 4.5.1（Go/Python）、前端 logo/关于、README、demo、部署手册迭代记录
  3. **push 准备**：主分支与 v4.3.1/v4.4.0/v4.4.1/v4.5.0/v4.5.1 五个 tag 待推送
- 说明：Desktop autotest1207 树（另一条 M 系列实现）状态审查已完成（见 D:\逆向分析报告\LinkSec-autotest1207-状态审查.md）；该树无 remote 且 index.lock 被占用，不在本次推送范围。

### v4.5.0（2026-12-07）· 完整迭代 🚀（M1 系列落地：治理门控重做 + agent 真循环 + 接缝地基）

- 变更范围：后端（Go）+ 文档
- 内容（按《M1 及后续详细实现清单 V1.1》执行，每条含拒绝路径验收）：
  1. **M1-1 治理门控重做（安全 P0，审批绕过漏洞闭环）**：新建 `internal/governance/` 决策模块——四段门（RBAC→功能收敛→危险命令→人机审批）单点决策；`X-Approval-Exec` 头改为与 executing 审批单 `exec_key` 精确匹配（伪造头一律忽略并走正常审批）；审批回放去 HTTP 化（Approve+Execute 直连领域函数）；`exec_key` 一次性、执行后清空；converge/approvalMW 装饰器链删除，收敛为单一 `guard`；危险命令合并 Go 7 条子串 + Python 20+ 基名黑名单（22 类，11/11 拦截回归）
  2. **M1-4 agent 真循环**：新建 `internal/agentloop/`——`Loop.Run`（工具调用→结果回流→下一轮；max_iters 真正生效、达上限优雅收尾）；LLM 真实适配器（`llmChatTools` 补 tools/tool_choice 并解析 tool_calls）；mock 确定性序列（对齐 Python `_mock_agent`）；`handleAIAgent` 接 `Loop.Run`（目标完整性 400 + 诚实计量：mock 标 estimated、真实按实际用量）
  3. **M1-2 工具目录统一调用器**：新建 `internal/toolinvoker/`——7 个内部工具唯一 schema 来源 + 统一门控/证据回调；`POST /api/tools/call` 内部工具返回 200（修复 F-TOOL-1「可列不可调」）；get_facts 越界 panic 修复
  4. **M1-3 扫描引擎接缝**：ToolRunner 注入接缝（fake 测试不装 nmap）；GetScan 值拷贝（杜绝 handler/goroutine 并发写同一指针，StopScan 修正共享指针）；addVuln 加锁；`go test -race` 通过
  5. **M1-5 记录粒度写穿（第一阶段）**：kvUnit 脏标记 + Persist 只落变更单元（写放大从 15 类全量 → 仅变更类）
  6. **M2-3 方法论文档化**：`agents/*.md`（13 子代理 + 3 主代理，YAML frontmatter：name/description/tools/max_iterations/kind，正文含授权前置/交接包/禁止嵌套委派铁律）+ `roles/*.yaml` + 加载器 + `GET /api/agents/methodology`
  7. **M2-5 事实黑板**：分类扩至 9 类（+exploit/note）；项目绑定改为最近更新项目（不再死绑第一个）
  8. **M2-1 语义迁齐（部分）**：漏洞状态机非法流转强制 400（F-FORK-2）；危险命令语义已随 M1-1 统一
  9. **M3-1 诚实计量（部分）**：mock 报告生成假 token（234/1993）归零
  10. **M3-6 pentest 利用评估**：默认 aggressive 配置（含 brute_force → exploit_check 真实执行）；任务书声明「不做爆破/仅扫描」时回落 full_pentest
- 验收：全量单测 PASS（新增 governance 9 项、agentloop 5 项、httpapi 11 项、methodology 2 项、scanner -race）；`go vet` 0
- 本阶段未完成（如实备案）：M2-1 Python 只读夹具（31 GET+10 写对照脚本未跑）、M2-2 泛型记录模块、M2-4 真多代理调度、M3-2/3/4/5（攻击链语义/execution_id 韧性/HITL 三模式/工作流画布）

### v4.4.1（2026-12-07）· 完整迭代 🔧（Kali 虚拟机实测闭环 6 项缺陷 + 部署验证）

- 变更范围：后端（Go）+ 前端版本标记 + 文档
- 内容：在 Kali 2026.3 虚拟机（192.168.92.137）真实部署并对授权目标（https://10.10.33.247）执行完整自动化渗透全链路，实测发现并闭环 6 项缺陷：
  1. **扫描阶段终态未回写**（阶段状态写入本地副本，stages 恒为 running）→ 切片元素直写 + skipped 标记（新增回归测试）
  2. **任务阶段聚合失真**（多扫描阶段映射同一任务阶段时末项覆盖）→ 聚合状态（done 优先）+ 跳过/失败计数与汇总结果
  3. **攻击链节点数显示 0**（graph.nodes 为 []map 被断言为 []any）→ 类型断言对齐
  4. **报告主机数恒为 0**（[]model.Host 无法被模板按 []any 计数）→ 归一化主机列表
  5. **扫描 ID 重启碰撞**（进程内计数器复位，任务→扫描追溯错乱）→ 加载历史最大值续接
  6. **URL 形态目标无法扫描**（nmap 不接受 https://host/path）→ 目标归一化（裸 IP/CIDR 原样保留）
- 验收：全量单测 PASS（新增 scanner 阶段终态回归）；Kali 实机复验全部通过（扫描 00000002 连续编号、阶段状态正确、报告「发现主机 1 台」、任务阶段聚合正确）；完整证据归档（任务/扫描/漏洞/攻击链/报告/审计 JSON + journal 日志），汇总见《LinkSec_Kali测试结果汇总_v4.4.1.docx》

### v4.4.0（2026-12-07）· 完整迭代 🚀（自动化渗透全链路任务：自然语言任务书 → 分阶段真实执行 → 证据与报告交付）

- 变更范围：后端（Go）+ 前端 + demo + 文档
- 内容：
  1. **全链路任务引擎**（Go `internal/httpapi/pentest.go`）：新增任务类型 `pentest`（自动化渗透）——自然语言任务书（goal）+ 目标完整性校验（缺失即拒绝）+ 八阶段确定性管线：侦察测绘 → 攻击面枚举 → 漏洞验证 → 利用评估（受控）→ AI 分析 → 攻击链构建 → 事实沉淀 → 报告交付；每阶段状态/证据数/结果、执行日志（上限 200 条）、总进度实时写入任务记录（GET /api/tasks/{tid} 可查）
  2. **真实执行与降级语义**：侦察~利用阶段由扫描引擎全阶段真实执行（阶段级证据映射回任务管线）；沙箱/无工具环境逐阶段跳过并留痕，任务以 failed（含可读原因）或 completed_with_warnings 收尾——与 v3.12 执行覆盖率语义一致
  3. **边渗透边记录**：攻击链按真实执行证据自动构建（沿用防幻觉门控）；确认认知写入项目事实黑板（target/finding 类）；渗透报告（Markdown）随任务生成，支持预览与 Word/PDF 导出
  4. **AI 计划增强**：LLM 已配置时自动生成阶段计划摘要（写入任务 plan.summary），未配置/失败时使用确定性管线——执行路径始终确定性，AI 只做计划文本
  5. **前端任务页升级**：任务类型「自动化渗透」（自然语言任务书 + 授权范围输入）、进度条与类型徽标、执行中 2s 自动刷新、全链路详情弹窗（阶段管线/证据数/执行日志/攻击链图谱/渗透报告预览与下载）
  6. **demo 同步**：任务管理页内置全链路演示（新建任务 → 8 阶段模拟推进 → 详情弹窗，含运行中实时刷新）
- 验收：`go vet` 0、全量测试 PASS（新增 2 项回归测试：缺目标拒绝 / 全链路阶段管线+日志+终态）；真实 UI E2E 14/14 断言通过（含自动化渗透任务终态、8 阶段详情、执行日志）；demo 演练验证（8 阶段推进→详情展示→图谱/报告入口）

### v4.3.1（2026-12-07）· 完整迭代 🔧（缺陷修复：任务执行 / 工具修复 / LLM 配置 / 改密链路）

- 变更范围：后端（Go + Python 版本标记）+ 前端 + 文档
- 内容：
  1. **扫描类任务真实执行**（Go）：`POST /api/tasks` 的 scan 类型此前仅入库不执行（任务永远 pending、无结果）；v4.3.1 创建后立即启动扫描引擎异步执行，终态（done/failed）与结果摘要/失败原因回写任务记录（含 scan_id、finished_at；缺目标直接失败并说明原因）
  2. **工具自动修复真实化**（Go）：`POST /api/tools/repair-all` 与 `/api/tools/install` 此前无论环境一律返回「需 root 手工执行」；v4.3.1 在 root 环境真实执行安装（apt-get / go install，带超时与结果复核），非 root 环境保持返回手工命令
  3. **LLM 配置生效与表单保留**（前端 + Go）：① 系统设置页此前自动刷新（运行中扫描每 3s 轮询重渲染）会清空正在填写的选项——v4.3.1 引入设置草稿保留（重渲染前暂存输入、渲染后回填，保存后清除）；② Go 侧 LLM 此前只读环境变量、忽略页面保存的 `llm_provider`（供应商预设/默认模型不生效，永远回落 mock）——v4.3.1 设置 > 环境变量 > 预设 的优先级全链路生效（页面配置供应商后 AI 分析走真实 LLM）
  4. **改密链路修复**（Go + 前端）：前端改密用 PUT 而 Go 仅注册 POST（首次登录强制改密 405 卡死）；响应形状 `{"ok":true}` 与前端期望 `{"status":"ok"}` 不符；改密后旧令牌被 pv 吊销导致会话 401。v4.3.1：双方法注册 + 形状对齐 + 改密后签发新令牌随响应返回、前端无缝续期
  5. **SSE 收尾修复**（前端）：扫描流结束后端发送命名事件 `event: done`，前端此前未监听导致 EventSource 无限重连；v4.3.1 监听 done 关闭流 + onerror 兜底（扫描非运行态即关闭）
- 验收（交付前自测全绿，证据见截图）：`go vet` 0 告警、全量测试 PASS（新增 3 项回归测试：LLM 设置生效 / 任务执行回写 / 工具修复结构）；真实 UI E2E（登录→强制改密→LLM 配置保存与自动刷新保留→AI 分析走页面配置的供应商→任务管理真实执行回写→扫描页状态与 SSE 收尾）9/9 断言通过

### v4.3.0（2026-12-01）· 完整迭代 🚀（MCP 客户端：外部工具接入智能体工具体系）

- 变更范围：后端（Go + Python）+ 部署手册 + 文档
- 内容：
  1. **MCP 客户端模块**：新增 `goserver/internal/mcpclient/` —— `mcp.json` 配置（stdio 自启动子进程 / streamable HTTP 双传输）、进程生命周期与会话握手、工具清单拉取与缓存；唯一新增依赖 `modelcontextprotocol/go-sdk v1.4.0`（构建需 Go 1.24+，`deploy-go/install.sh` 已自动适配）
  2. **确定性安全门控（代码级，非提示词级）**：`enabled=false` 一律拒绝；`tools_allowlist` 白名单；单次参数 JSON 32KB 上限；每会话外部调用预算（默认 50）；单次超时（默认 30s）；结果 50KB 截断并落盘 `data/tool_results/`
  3. **接入 agent 工具体系**：Go 新增 `GET /api/tools`（内部白名单 7 项 + 外部 MCP 工具 OpenAI function schema 合并清单）与 `POST /api/tools/call`（统一执行入口，返回证据元数据）；Python `_real_agent` 动态追加外部工具 schema、`mcp__*` 调用统一经 Go 网关转发（门控拒绝原因写入 tool_calls）；每次外部调用（含被门控拒绝）追加攻击链证据链 `agent-tools-evidence` 证据节点
  4. **内部服务鉴权**：`LINKSEC_INTERNAL_TOKEN` + `X-LinkSec-Internal` 请求头（Python↔Go 服务间调用，未配置令牌 401）
  5. **验收闭环（5/5）**：① 无 mcp.json 冒烟与 v4.2.0 行为一致；② filesystem MCP 端到端（智能体真实调用外部工具 → 结果 + 证据记录可查，附日志摘录）；③ 门控冒烟（enabled=false 拒绝原因入 tool_calls 与证据链）；④ Python mock 模式回归与 v4.2.0 一致；⑤ 交付说明（文件清单 / API 示例 / 已知限制，见 `docs/v4.3.0-MCP接入交付说明.md`）
  6. **文档与示例**：部署手册新增「附录 Q　外部 MCP 工具（v4.3.0）」；最小可复现示例 `scripts/mcp_demo/`（filesystem MCP + stub LLM，无需真实 API Key）

### v4.2.0（2026-11-30）· 完整迭代 🚀（安全闭环 + 真实攻击链 + AI 编排打通）

- 变更范围：后端（Python + Go）+ 前端 + 文档
- 内容：
  1. **安全审计 F1-F10 闭环**：F1 Python SSRF 逐跳复校（重定向每跳重新校验，禁跳内网）；F2 危险命令拦截扩展（find -delete/mkfs.*/mke2fs/truncate/chattr/覆写关键文件/内联解释器删除等 9 条绕过向量全拦截，实测 11/11）；F3 审批角色门控（仅管理员可审批，叠加职责分离）；F4 审批 executing 窗口重启回收；F6 回放补全 Content-Type/User-Agent；F7 Go SSRF 全量校验（DNS 解析+全私网段+十进制/八进制 IP 归一化+重定向逐跳复校）；F8 Go 审批回放执行（httptest 以审批人身份重放，executed/failed 留痕）；F9 Go 审批职责分离；F5 Go 审批门中间件化（X-Approval-Exec 豁免防递归）；F10 Go 补 SSE 实时日志流与单条漏洞 GET
  2. **攻击链自动构建（真实证据 DAG）**：新增 `backend/chain_builder.py`（Go 同构 `llm.go`）——扫描完成后基于真实工具执行记录/主机/端口/服务/漏洞确定性构建攻击链 DAG（discovers/has/runs/vulnerable/enables 边 + 权重 + 风险评分 40-100）；**无工具执行拒绝生成（防幻觉门控）**；扫描完成自动建链 + `POST /api/chains/auto-build` 手动触发；图谱接口返回完整 DAG；前端攻击链页新增「从扫描自动构建」
  3. **真实 AI 编排打通（Go 侧）**：openai_compatible 协议真实 LLM 客户端（LLM_PROVIDER/LLM_MODEL/LLM_API_KEY/LLM_BASE_URL/LLM_THINKING，thinking 开关与空正文诊断对齐 Python）；AI 分析/单智能体/深度模式真实调用，无 Key 自动回退 mock
  4. **agent 工具集扩充（边渗透边记录）**：Python/Go agent 循环新增 upsert_project_fact / record_vulnerability / get_facts 三个工具（事实黑板双写 + 已验证漏洞记录）；目标完整性校验（缺少 IP/CIDR/域名/URL 拒绝执行）；迭代轮次上限放宽（默认 20、上限 40）
  5. **去外部痕迹**：仓库内全部外部产品名称引用清理（代码注释/CHANGELOG/前端/手册生成器，7 处）
- 实测：F2 拦截 11/11；SSRF 内网/数字 IP 拒、公网放行；Python 自动建链 9 节点 8 边（风险 90 高危）入库；Go 审批全链路（operator 202→自批 403→admin 批准→回放 executed 200）；Go SSE 实时流推送；双后端构建/语法全通过
- 交付物：`LinkSec_AutoTest_AI_v4.2.0.zip`、`LinkSec_AutoTest_AI_v4.2.0-UI1_功能演示demo.html`、部署手册（附录 R）

### v4.1.0（2026-11-30）· ❌ 已废弃（回滚至 v4.0.0）

- 变更范围：前端 React 化（frontend-react/）+ demo —— **已整体废弃并回滚**
- 废弃原因：产品决策废弃本版本（demo 白屏等质量问题触发）；工作树与 tag 已回退，当前基线为 v4.0.0（Go 后端 + 单文件 HTML 前端）
- 遗留教训（已归档至 docs/问题知识库.md KB-12，供未来前端重构参考）：
  1. UI 库大版本迁移必须对照新版类型声明做全量 API 对账（HeroUI v2 `Card.Body` → v3 `Card.Content`）
  2. 树根组件必须包裹 Error Boundary，避免单点 API 错误整页白屏
  3. 「构建通过 ≠ 可用」：需补运行时冒烟（无头浏览器断言 console 无 error）
  4. 依赖声明必须完整（vite-plugin-singlefile 等）
  5. 大文件/多小文件的 npm install 与 git 操作在跨盘挂载环境极慢，构建应在本地高速盘执行
- 交付物：无（已撤回）

> 以下两条为 v4.1.0 发布时的原始记录，保留作历史存档。

### v4.1.0-UI1（2026-11-30）· 纯 UI 迭代 🎨（HeroUI v3 规范完整落地）

- 变更范围：前端（React 化）+ demo（引入前端构建链，部署方式随之调整，故与 v4.1.0 合并交付）
- 内容：按「HeroUI 开发最佳实践（强制规则）」执行——先读包内 `llms.txt`（@heroui/react 3.2.8）再写代码；React 19 + Tailwind v4 + HeroUI v3 全新前端（frontend-react/，24 页面全部迁移）；组件一律 barrel 导入 + 点号子组件（Card.Header/Modal.Dialog/Switch.Content…）；语义 token 色彩体系（源码零裸色值，平台注册 brand/matrix/risk-*/terminal-bg）；Tailwind 刻度间距；ConfirmDestructive 统一破坏性确认；FormField 表单原语 + 可见 label + aria 校验；icons.jsx 图标统一入口；按钮「动词+对象」+ isPending；离线 demo 内置演示数据回退（双击即开）
- 合规自检：裸色值/任意值/原生控件/isLoading 扫描全部为零

### v4.1.0（2026-11-30）· 完整迭代 🚀（前端 React 化 + HeroUI v3）

- 变更范围：前端架构 + 部署 + 文档；后端与 API 契约零改动
- 内容：
  1. **前端全面 React 化**：frontend-react/（Vite + React 19 + Tailwind CSS v4 + @heroui/react 3.2.8 + @tabler/icons-react）；原单文件 HTML 的 24 个页面全部迁移为 HeroUI 组件实现；莱茵风开机/登录层（canvas 粒子）保留
  2. **构建链**：`npm run build` → dist/（Nginx 托管）；`LINKSEC_SINGLEFILE=1 npm run build` → dist-demo/index.html（单文件离线 demo，内置演示数据回退）；vite dev/preview 代理 /api 到 Go 后端 15001
  3. **部署调整**：前端由「复制单文件」改为「npm install && npm run build → Nginx root 指向 dist」；package.py 排除规则同步（排除 node_modules、保留 dist）
  4. **AGENTS.md 纪律文件**：写入 HeroUI 规范第 0 条（先读 llms.txt）与合规要点
- 实测：npm build 通过（dist 622KB JS / 468KB CSS）；vite preview + Go 后端代理链路（页面/健康/登录 200）；单文件 demo 全内联可离线打开；合规扫描（裸色值/任意值/原生控件/isLoading）为零
- 交付物：`LinkSec_AutoTest_AI_v4.1.0.zip`、`LinkSec_AutoTest_AI_v4.1.0-UI1_功能演示demo.html`（React 单文件离线版）、部署手册（附录 Q：React 前端）

### v4.0.0（2026-11-30）· 完整迭代 🚀（Go 化 + Postgres 合并里程碑）

- 变更范围：后端（全新 Go 实现）+ 部署 + 文档；**前端零改动**（API 契约对齐）
- 内容：
  1. **Go 后端（goserver/，约 4,700 行）**：`cmd/linksec` + `internal/{config,store,model,rbac,scanner,report,httpapi}` 七包；114 个 API 路由全部对齐 Python 版契约（31 项 GET + 10 项写操作双后端对照实测 0 不一致）
  2. **存储层双后端**：`LINKSEC_PG_DSN` 存在 → Postgres（pgx，kv(k,v jsonb)）；否则 SQLite——且 SQLite 后端与 Python 版 linksec.db **同构直读**，单机迁移零成本；启动装载 + 写穿持久化 + 重启 interrupted 标记
  3. **RBAC**：无状态 HMAC-SHA256 签名 token（跨进程校验/改密 pv 吊销/登出黑名单）、scrypt、18 项权限目录、自定义角色 CRUD、auth gate 中间件——KB-01 类多进程状态问题结构性消除
  4. **扫描引擎**：5 配置 8 阶段 os/exec 编排（nmap 主机发现/端口 XML/NSE/nuclei/nikto/hydra），v3.12 语义（tools_used 真实化/skipped_stages/warnings/failed 门槛）完整保留
  5. **报告导出四格式**：md/html/docx（stdlib 最小 OOXML）/pdf（freetype 图片式，运行时发现系统 CJK 字体含 TTC 首字体提取；docx/pdf 均经工具校验有效）
  6. **扩展模块**：资产/组件/审批（人机协同审批门）/机器人（Webhook SSRF 校验）/知识库/技能/任务/通知/攻击链图谱/C2/WebShell/终端（收敛守卫 + 危险命令拦截）/智能体（模板+CRUD+工具白名单运行+编排+执行记录）/工具巡检（13 工具+修复命令）/源码审计（NL→计划→异步作业）/AI 分析·编排·agent 工具循环（mock）/Token 台账
  7. **部署**：`deploy-go/install.sh` + `linksec-go.service`——**单二进制**（CGO_ENABLED=0 纯静态，无 venv/gunicorn），默认 15001 与 Python 版 15000 同机并存，切换时改端口即可
- 已知差异备案（goserver/README.md）：① 收敛守卫顺序（Go 403 直接拒绝，Python 先生成审批单）；② PDF 中文依赖系统 CJK 字体；③ 真实 LLM 供应商接入（openai_compatible/anthropic）后续迭代补齐
- 实测：双后端契约对照（31 GET + 10 写操作一致）、审批流、扫描 failed 语义、改密吊销、四格式导出（pypdf/zipfile 校验）、重启持久化恢复、收敛守卫、危险命令拦截
- 交付物：`LinkSec_AutoTest_AI_v4.0.0.zip`、部署手册（附录 P：Go 后端）

### v3.14.0-UI1（2026-11-30）· 纯 UI 迭代 🎨（HeroUI 风格升级）

- 变更范围：前端界面 + demo（不改变后端接口与部署方式）
- 内容：参照 [HeroUI](https://heroui.pro) 流行设计语言升级界面——设计令牌对齐 HeroUI 默认主题（主色 `#006FEE`、成功 `#17c964`、警告 `#f5a524`、危险 `#f31260`）；Inter 字体；圆角体系 8/12/14px；柔和分层阴影；按钮/卡片/导航/徽标/表格/表单/弹窗/Toast/KPI 卡片全面现代化（焦点环、悬浮提升、激活态药丸）；demo 同步深色版 HeroUI 覆写层
- 附：`HeroUI_MCP_接入指南.md` 与 `claude_desktop_config_heroui.json`（Claude Desktop 接入 HeroUI Pro MCP 的配置与说明，Pro MCP 覆盖 Pro+OSS 双包文档）

### v3.14.0（2026-11-30）· 完整迭代 🚀（自然语言源码审计）

- 变更范围：后端 + 前端 + demo
- 内容：
  1. **自然语言源码审计（移植 ocr-agent 编排模式）**：新增 `backend/code_audit.py`——「自然语言需求 → LLM 意图解析（目录树+需求 → 扫描计划 JSON）→ 异步审计作业 → 可视化发现」完整链路；意图解析复用平台 LLM Provider（供应商/Key 与 AI 分析一致），无 Key 回退 mock 规划器（按需求关键词与目录树确定性拆分，含路径存在性校验防 LLM 幻觉）；执行引擎优先 OpenCodeReview CLI（`ocr scan --repo --path --background --exclude --format json`），未安装时用内置演示 findings 生成器（关键词映射 8 类漏洞模板）保证全流程可演示；作业异步执行 + 状态/日志/结果轮询，SQLite 持久化（重启中断标记 interrupted）
  2. **接口**：`POST /api/code-audit/plan`（生成计划）、`POST /api/code-audit/jobs`（启动异步作业）、`GET /api/code-audit/jobs/<id>`（状态/日志/结果）、`GET /api/code-audit/jobs`（历史列表）
  3. **前端**：左侧新增一级导航「源码审计」——自然语言输入 → AI 计划预览（任务拆分/排除模式/人工确认）→ 作业实时轮询 → KPI 统计（发现数/严重度分布）→ 发现表（严重度徽标/类别/文件:行/修复建议）→ 执行日志流 → 历史作业列表
  4. **demo**：同页完整模拟（计划生成 → 逐条发现的动画式作业推进 → 统计与表格实时刷新 → 历史列表）
- 实测：计划（mock planner 5 任务）、作业端到端（20 条发现、严重度统计、日志流）、ocr CLI 检测与降级路径、中断标记；前后端与 demo JS 语法通过
- 交付物：`LinkSec_AutoTest_AI_v3.14.0.zip`、`LinkSec_AutoTest_AI_v3.14.0-UI1_功能演示demo.html`、部署手册（附录 O：源码审计与 HeroUI 升级）

### v3.13.0（2026-11-30）· 完整迭代 🚀（小改版：功能收敛 + 工具自动修复 + 智能体编排）

- 变更范围：后端 + 前端 + demo
- 内容：
  1. **收敛「终端」功能**：新增 `terminal_enabled` 开关（默认关闭）；前端侧边栏隐藏终端入口，系统设置页新增开关；后端 `/api/terminal/*` 关闭时统一返回 403。同时为 v3.10 的 C2/WebShell 收敛补齐**路由守卫**（此前仅隐藏入口、接口未禁用，与文档不符）——`/api/c2/*`、`/api/webshells/*` 关闭时同样 403，统一 `_converge()` 装饰器实现
  2. **工具巡检自动修复**：`tools_center.repair_all()` 批量自动安装全部缺失工具（逐项 try_install + 结果报告）；`POST /api/tools/repair-all`；前端新增「自动修复全部缺失」按钮与修复结果弹窗（已修复/失败+手工命令/重新巡检）
  3. **智能体管理自主编排模式升级**：① 单智能体运行——`POST /api/agents/<id>/run` 按该智能体职责（系统提示词）与工具白名单自主执行（agent_run 支持自定义 system；白名单外工具不可用；reporter 无工具=纯分析）；② 编排中心——`POST /api/agents/orchestrate` 选择参与智能体+编排模式（single/deep/plan-execute/supervisor），结果返回分工结论与汇总；③ 执行记录——`GET /api/agents/runs` 持久化（SQLite，保留 100 条）；前端智能体页升级为「智能体列表 / 编排中心 / 执行记录」三页签
  4. **demo PDF 真实生成**：报告下载 PDF 不再仅提示——离线最小 PDF 生成器（canvas 渲染中文 → 每页 JPEG → PDF 1.4 封装（xref/startxref 正确），无外部依赖），点击即下载真实可打开的 PDF 文件
- 实测：收敛守卫（terminal/c2/webshells 默认 403）；repair-all（沙箱非 root 返回 12 项手工命令）；agent run/orchestrate/runs 端到端；PDF 容器经 pypdf 校验（页数/MediaBox/图像解码无告警）；前后端与 demo JS 语法通过
- 交付物：`LinkSec_AutoTest_AI_v3.13.0.zip`、`LinkSec_AutoTest_AI_v3.13.0-UI1_功能演示demo.html`、部署手册（附录 N：v3.13 小改版）

### v3.12.0（2026-11-30）· 完整迭代 🚀（问题知识库闭环版）

- 变更范围：后端 + 前端 + 部署（KB-01/03/04/08/09/10 修复）
- 内容：
  1. **KB-01 修复：无状态签名 token（P0 会话分裂根治）**：登录 token 由进程内存表改为 itsdangerous 签名令牌（Flask 自带依赖，无新增包）；签名密钥 env `LINKSEC_SECRET` 优先、否则 SQLite 持久化一次生成，多 gunicorn worker 共享校验，同一 token 不再 401；token 内嵌密码版本指纹（pv=sha256(pwd)），改密自动吊销全部旧会话（保留 v3.7 安全语义）；logout 采用进程内黑名单（无状态折衷，跨 worker 注销依赖 TTL 与改密吊销，已在注释与手册注明）；deploy-ubuntu/linksec-test.service 注明多 worker 已安全
  2. **KB-03 修复：推理模型思考预算兼容**：`LLM_THINKING` 开关（默认 disabled，DeepSeek 系请求携带 `thinking:{"type":"disabled"}`）；thinking 开启时 max_tokens 下限 4096；正文为空但存在 reasoning_content 时抛出明确诊断（提示设置 LLM_THINKING=disabled），不再静默空正文
  3. **KB-09 修复：tools_used 真实化**：discovery/port_scan/service_enum/vuln_scan/web_scan/brute_force 仅在工具实际执行后记录 tools_used；新增 `skipped_stages` 跳过节段清单与 `warnings` 警告计数
  4. **KB-10 修复：扫描完成门槛**：含工具阶段却 0 工具执行 → 状态置 `failed` 并给出「请先通过工具巡检修复缺失工具」指引；存在警告 → `completed_with_warnings`；前端扫描历史新增状态徽标（含警告数）与「日志(N跳过)」弹窗（展示实际执行工具/跳过节段/警告数/完整日志）；扫描配置下拉注明 quick_recon 不含漏洞扫描（KB-08 文档补强）
  5. **KB-04 修复：部署文案版本注入**：linksec-test.service Description 改用 `__VERSION__` 占位符，install-test.sh 以 `VER` 变量注入（sed 管道，源文件保持幂等）；release.sh 版本标记环节同步更新 VER 行
- 实测：跨 worker（双 RBAC 实例共享 secret）token 校验/改密吊销/篡改拒绝/登出黑名单；假 DeepSeek 服务端验证 thinking 参数与空正文诊断；沙箱工具缺失扫描 → failed + skipped_stages/warnings 正确；前端 JS 语法通过；bash -n 通过
- 交付物：`LinkSec_AutoTest_AI_v3.12.0.zip`、`LinkSec_AutoTest_AI_v3.12.0-UI1_功能演示demo.html`、部署手册（附录 M：v3.12 知识库闭环修复）

### v3.11.0（2026-11-30）· 完整迭代 🚀

- 变更范围：后端 + 前端 + 文档（智能体/角色补课）
- 内容：
  1. **智能体管理（新增一级导航「智能体」）**：新增 `backend/agents.py` 智能体中心——内置 侦察/分析/利用/报告 四个命名智能体，每个智能体绑定职责、系统提示词、模型、工具白名单与启停状态；SQLite 持久化；`GET/POST /api/agents`、`PUT/DELETE /api/agents/<id>`、`POST /api/agents/<id>/toggle`（写操作 admin-only）；前端智能体卡片页支持新建/编辑/启停/删除（内置可禁不可删）
  2. **报告智能体提示词升级（用户提供规范）**：内置「授权状态」（授权前置裁决，不质疑/不核实/不反问）、「禁止项」（不输出武器化利用细节、不再调度 task）、「输出格式」五段式（Executive Summary / Findings & Evidence / Timeline & Process / Remediation Roadmap / Appendix）、「边渗透边记录」（确认认知即 upsert_project_fact、验证漏洞即 record_vulnerability，无工具时交付「待落库」条目）；内置模板版本化（tpl_ver=2）自动升级已部署实例，保留启用状态与自定义模型
  3. **角色管理（自定义角色 + 权限组合）**：rbac.py 新增 18 项权限目录 `PERM_CATALOG` 与角色 CRUD（create/update/delete，内置角色保护、被引用角色禁删）；`GET /api/roles/catalog`、`POST /api/roles`、`PUT/DELETE /api/roles/<id>`（写操作 admin-only）；自定义角色可直接用于新建用户并精确生效（权限逐项校验）
  4. **AI 编排联动**：`ai_analyst.bind_agents` 绑定智能体名册，supervisor 模式优先以启用中的命名智能体作为专家视角，编排结果返回参与智能体清单
- 实测：角色创建→用户挂载→登录→权限精确生效（无 vuln:write 被 403、scan:write 放行、GET 只读开放）；智能体 CRUD/启停/内置保护；禁用后名册即时排除；报告智能体提示词迁移（tpl_ver 2）生效；前端/演示 JS 语法通过
- 交付物：`LinkSec_AutoTest_AI_v3.11.0.zip`、`LinkSec_AutoTest_AI_v3.11.0-UI1_功能演示demo.html`、部署手册（附录 L：智能体与角色管理）

### v3.10.0（2026-11-30）· 完整迭代 🚀

- 变更范围：后端 + 前端 + 工具链
- 内容：
  1. **报告预览与下载（扫描级报告接口）**：新增 `backend/report_export.py`——报告支持 Markdown / HTML / Word(.docx) / PDF 四种格式导出；`GET /api/ai/report/<scan_id>/preview` 结构化预览（21 个内容块），`GET /api/ai/report/<scan_id>/export?format=md|html|docx|pdf` 下载（接口为扫描级，非项目级）；Word 用 python-docx、PDF 用 reportlab（纯 Python，无系统依赖）；扫描报告页新增「预览 / 下载」操作，可一次生成全套格式
  2. **收敛 C2 与 WebShell（新版本隐藏）**：默认 `c2_enabled=False`、`webshell_enabled=False`；前端侧边栏不再展示 C2/WebShell 入口，后端相应路由返回功能已禁用；系统设置页保留管理员开关，按需显式启用；修复 settings 默认值写入副本不生效的缺陷（改为直接写入真实 `_settings`）
  3. **渗透测试工具自动巡检（一级目录）**：新增 `backend/tools_center.py`——内置 13 种工具定义（nmap/masscan/nikto/hydra/enum4linux/whatweb/gobuster/smbclient/nuclei/subfinder/ffuf/sqlmap/curl）；`GET /api/tools/status` 巡检安装状态并生成缺失修复命令；`POST /api/tools/install` 以 root 执行自动安装、非 root 返回手工命令；前端左侧新增「工具巡检」一级分组（与分析报告、系统平级），显示工具健康度徽标、一键修复
  4. **依赖更新**：requirements.txt 新增 `python-docx==1.1.2`、`reportlab==4.2.5`
- 实测：沙箱验证报告预览 21 块、docx/pdf/md/html 四种导出均有效；13 工具巡检、安装命令正确、非 root 返回手工命令；c2_enabled/webshell_enabled 修复后返回 False；前端 JS 语法通过
- 交付物：`LinkSec_AutoTest_AI_v3.10.0.zip`、`LinkSec_AutoTest_AI_v3.10.0-UI1_功能演示demo.html`、部署手册（附录 K：报告导出与工具巡检）

### v3.9.0（2026-11-30）· 完整迭代 🚀

- 变更范围：后端 + 前端 + 工具链（基座补课）
- 内容：
  1. **LLM 多供应商接入**：新增 `backend/llm_providers.py` 抽象层——anthropic（原生 SDK）与 openai_compatible（GLM / Z.ai / DeepSeek / Kimi / 通义千问 / OpenAI / 自定义 BaseURL）统一 chat 与工具调用协议；支持供应商别名（`glm`/`deepseek`/`kimi`…自动预设地址）；配置优先级 settings > 环境变量（LLM_PROVIDER/LLM_MODEL/LLM_API_KEY/LLM_BASE_URL）> 旧 ANTHROPIC_API_KEY > mock；系统设置页新增「LLM 供应商」配置面板，保存即时生效无需重启；agent 工具循环兼容 OpenAI tool_calls 协议（归一化为内部 tool_use）
  2. **任务持久化补强**：系统设置入 SQLite 持久化（settings 存储单元）；重启时运行中/待处理扫描与任务自动标记 interrupted 并审计留痕
  3. **交付管线**：新增 `Makefile`、`scripts/release.sh`（一键版本标记→打包→手册→提交→tag，--push 推送）、`scripts/package.py`（zip 打包排除数据/环境文件）、手册生成器入库 `scripts/generate_deploy_doc.js`
  4. **Postgres 迁移设计**：`docs/architecture/postgres-migration.md`（存储后端抽象、双图数据模型 v2、迁移步骤、兼容策略，v4.0 实施）
- 实测：GLM 协议端到端（假服务端验证 analyze/agent 工具循环）、settings 重启恢复、interrupted 标记、mock 回退、前端 JS 语法
- 交付物：`LinkSec_AutoTest_AI_v3.9.0.zip`、`LinkSec_AutoTest_AI_v3.9.0-UI1_功能演示demo.html`

### v3.8.0-beta.1（2026-11-23）· 测试版本 🧪

- 变更范围：前端 + Ubuntu 部署 + 端口隔离
- 内容：
  1. **大字体 UI**：正文 15px、导航 13.5px、表格 12.5px、输入框 13.5px、页面标题 24px；1200/900px 响应式布局，提升桌面可读性
  2. **Ubuntu 22.04/24.04 适配**：提供 `deploy-ubuntu/install-test.sh`、独立 `linksec-test.service` 与 Nginx 配置；使用非 root 服务用户 + CAP_NET_RAW/CAP_NET_ADMIN
  3. **同机共存端口隔离**：测试前端 `18080`、后端仅监听 `127.0.0.1:15000`；容器/服务/卷/数据库均采用 `linksec-test-*` 独立命名，不影响稳定版 v3.7.0 的 80/5000
  4. **Docker 测试栈**：新增 `docker-compose.test.yml`、`.env.test.example`、`docker/nginx-test.conf`、`docker/Dockerfile.frontend-test`；前后端使用 host 网络，后端不对公网暴露
  5. **API 同源路由**：前端统一使用同源 `/api`，测试前端 18080 自动反代测试后端 15000，不误连稳定版 5000
- 交付物：`LinkSec_AutoTest_AI_v3.8.0-beta.1.zip`、`LinkSec_AutoTest_AI_v3.8.0-beta.1-UI1_功能演示demo.html`

### v3.7.0（2026-11-20）· 完整迭代 🚀

- 变更范围：后端 + 前端 + 部署（安全加固，依据 code-audit.md 修复）
- 内容：
  1. **H1 存储型 XSS 修复**：前端新增 `esc()` HTML 转义，项目名/漏洞名/主机/资产/组件/扫描目标等全部用户可控字段插值已转义（产品 83 处 + demo 70 处）
  2. **H2 SSRF 修复**：`bots.py` 新增 `_validate_url`（仅 http/https，默认拒绝私网/回环/链路本地/保留地址），机器人 webhook 与通知发送均校验；内网自建场景可设 `LINKSEC_SSRF_ALLOW_PRIVATE=1` 放行
  3. **H3 命令执行边界**：`_dangerous_cmd` 统一拦截（rm/mkfs/dd/shred/分区/关机等危险命令 + `> /dev/sd` 重定向模式），应用于终端 exec/stream 与 WebShell exec
  4. **M2 CORS 收紧**：默认关闭跨域（同源部署），开发环境经 `LINKSEC_CORS_ORIGINS` 配置
  5. **L2 改密吊销**：修改密码后吊销该用户全部 token
  6. **L1 依赖升级**：flask 3.1.3 / flask-cors 6.0.1 / anthropic 0.40.0 / gunicorn 23.0.0
  7. **M1 TLS**：新增 `docker/nginx-tls.conf` HTTPS/安全头示例；清理未使用 import
- 交付物：`LinkSec_AutoTest_AI_v3.7.0.zip`、`LinkSec_AutoTest_AI_v3.7.0-UI1_功能演示demo.html`

### v3.6.0-UI5（2026-11-16）· 纯 UI 迭代 🎨

- 变更范围：前端界面（开机动画背景升级，不涉及后端接口与部署）
- 内容：开机层背景升级为「深绿网格+粒子」风格——深绿径向渐变底色 + 绿色细网格（中心渐隐、呼吸微光）+ canvas 自绘漂浮粒子数据流（70 颗粒子上浮漂移）；六边形 LS 字标、居中日志排版、分段进度条与音效保持不变
- 交付物：`LinkSec_AutoTest_AI_v3.6.0-UI5.zip`、`LinkSec_AutoTest_AI_v3.6.0-UI5_功能演示demo.html`

### v3.6.0-UI4（2026-11-16）· 纯 UI 迭代 🎨

- 变更范围：前端界面（开机动画音效，不涉及后端接口与部署）
- 内容：为莱茵风开机动画补充配套音效（Web Audio API 全合成，零外部音频文件，单文件离线可用）：
  - 打字滴答声（逐字符）· 自检行完成提示音 · 节点确认音 · 自检成功上行琶音 · ACCESS GRANTED 低音和弦 · 验证失败提示音
  - 新增「点击/ENTER 启动」闸门（符合浏览器自动播放策略，也是开屏交互惯例）；右上角 🔊/🔇 静音开关
- 交付物：`LinkSec_AutoTest_AI_v3.6.0-UI4.zip`、`LinkSec_AutoTest_AI_v3.6.0-UI4_功能演示demo.html`

### v3.6.0-UI3（2026-11-16）· 纯 UI 迭代 🎨

- 变更范围：前端界面（登录界面替换，不涉及后端接口与部署）
- 内容：**登录界面替换为「莱茵生命风」开机/身份验证动画**（自绘 CSS/SVG，无视频素材）：
  - 开机动画：六边形徽标 + 逐行打字自检 + 分段进度条 + 扫描线 CRT 质感
  - IDENTITY VERIFICATION 三确认节点：① 授权声明确认 → ② 环境自检（真实调用 /api/health 展示版本与工具链可用数，非伪造进度）→ ③ 身份认证（终端风凭证输入，接真实 POST /api/auth/login）
  - ACCESS GRANTED 欢迎页（用户+角色+令牌签发）→ 退场动画进入工作台
  - 支持点击节点或 ENTER 推进；退出登录后重新进入开机流程
- 说明：视觉风格参考社区流行风格，全部元素为原创绘制（六边形徽标/文案/动画），未使用任何第三方素材
- 交付物：`LinkSec_AutoTest_AI_v3.6.0-UI3.zip`、`LinkSec_AutoTest_AI_v3.6.0-UI3_功能演示demo.html`

### v3.6.0-UI2（2026-11-16）· 纯 UI 迭代 🎨

- 变更范围：前端界面（不涉及后端接口与部署）
- 内容：组件能力全面入 UI——总览面板新增「组件」统计卡片（6 卡布局）；底部状态栏新增组件计数；组件管理页新增类型筛选 Tab 与关键词搜索、点击行打开组件详情弹窗（主机实例+关联漏洞+类型/来源）；登录框新增版本徽标
- 交付物：`LinkSec_AutoTest_AI_v3.6.0-UI2.zip`、`LinkSec_AutoTest_AI_v3.6.0-UI2_功能演示demo.html`

### v3.6.0（2026-11-16）· 完整迭代 🚀

- 变更范围：后端 + 前端 + 文档
- 内容：**组件管理**——目标主机软件组件台账（Web服务器/中间件/框架/数据库/组件库/操作系统/网络设备），补全「资产 → 组件 → 漏洞/CVE」关键中间层：
  - 新增 `backend/components.py`：组件台账（名称+版本自动去重）、主机实例关联、漏洞关联、类型/关键词检索、统计
  - 扫描完成后**自动从服务指纹提取组件**（nmap service/product/version → 组件，常见服务自动分类）；支持手动提取与手动录入
  - 新接口：`GET/POST /api/components`、`/api/components/stats`、`/api/components/extract`、`GET/PUT/DELETE /api/components/:id`、`GET/POST /api/components/:id/vulns`
  - 前端新增「组件管理」页（统计卡片/类型筛选/主机实例/漏洞关联/从扫描提取）
  - 组件数据随 SQLite 持久化
- 实测：提取 4 个组件（Tomcat/MySQL/nginx/OpenSSH，自动分类正确）、重复创建去重、主机实例关联、统计全部通过

### v3.5.0（2026-11-13）· 完整迭代 🚀

- 变更范围：后端 + 前端 + 文档（安全整改）
- 内容：
  1. **P0 安全整改**：审批重放窗口关闭（一次性 exec_key + executing 状态机）、职责分离（不可自审）、admin 免审批改为可配置且默认关闭；密码哈希升级 scrypt（16 字节盐，旧哈希登录自动升级）；默认口令首次登录强制改密；webhook 密钥 API 掩码回显；终端/WebShell/通知异常信息收敛（仅审计留痕）
  2. **P1 Agent 工具调用循环**：新增 `POST /api/ai/agent`——Claude function calling（tools 协议）真实驱动扫描引擎（nmap_scan/list_assets/get_scan/create_report），模拟模式亦真实调用工具；前端新增「Agent 工具调用」面板（调用轨迹+结论+Token）；「多智能体编排」措辞修正为「多模式 AI 编排」
  3. 整改复查文档：`docs/security-remediation.md`（核验结论 + 整改记录 + P2/P3 待办清单）
- 说明：政府域名拦截（tool_guard）维持不实现（项目方决策，风险自担，见整改文档）

### v3.4.0-UI2（2026-11-13）· 纯 UI 迭代 🎨

- 变更范围：前端界面（logo 与 favicon 替换，不涉及后端接口与部署）
- 内容：顶部 logo 由文字图标替换为品牌 logo 图片（frontend/public/logo.png，512×512）；新增 favicon.ico（含 16/32 等多尺寸）；产品前端与演示 demo 同步替换（demo 内嵌 base64 保持离线单文件）
- 交付物：`LinkSec_AutoTest_AI_v3.4.0-UI2.zip`、`LinkSec_AutoTest_AI_v3.4.0-UI2_功能演示demo.html`

### v3.4.0-UI1（2026-11-13）· 纯 UI 迭代 🎨

- 变更范围：前端界面（仅演示页面，不涉及产品后端代码与部署）
- 内容：功能演示 HTML 升级至 v3.4.0——新增「Token 用量」页面（对话/任务双维度 + 单条明细，模拟 /api/ai/tokens 接口）、AI 分析页单次用量展示、扫描任务自动计入任务维度 Token；同步去特征化（编排面板等文案）
- 交付物：`LinkSec_AutoTest_AI_v3.4.0-UI1_功能演示demo.html`

### v3.4.0（2026-11-13）· 完整迭代 🚀

- 变更范围：后端 + 前端 + 文档
- 内容：
  1. **去特征化**：清除源码中全部外部参考特征（注释、路径名、流程名、外部下载链接等）；`backend/Dockerfile` 的 nuclei 改用 Kali 官方源安装，移除全部外部下载调用
  2. **Token 用量统计（按单个任务 / 单次对话维度，非全局汇总）**：新增 `backend/token_usage.py`；AI 分析、多智能体编排、技能执行、攻击链分析、AI 分析任务、扫描 AI 阶段与报告生成均按所属对话/任务记录输入/输出/总 Token；模拟模式为启发式估算、真实 AI 模式使用 API 精确值；新增接口 `GET /api/ai/tokens?scope=conversation|task`、`GET /api/ai/tokens/stats`、`GET /api/ai/tokens/<id>`；前端新增「Token 用量」页面（对话/任务双维度 + 单条明细）与 AI 页单次用量展示

### v3.3.1（2026-11-13）· 完整迭代 🚀

- 变更范围：部署交付
- 内容：私有部署源结构（长期源码部署源）——`deploy-server/` 新增 `gen_latest.py`（latest.json 版本清单生成）、`nginx-deploy.conf`（8443 只读静态托管，仅放行清单/日志/部署包三类文件）、`update.sh`（客户端更新：版本比对 / SHA256 校验 / 自动备份 / 失败回滚 / --check / --force / --rollback）
- 部署源地址约定：`https://134.175.131.134:8443`
- 版本号：应用 health 与前端平台信息同步升级为 v3.3.1

### v3.3.0-UI1（2026-11-13）· 纯 UI 迭代 🎨

- 变更范围：前端界面（仅交付演示页面，不涉及产品后端代码与部署）
- 内容：v3.3 全功能演示 HTML（单文件离线可用）——登录/RBAC、总览面板、资产管理、审批中心、机器人接入、用户与角色、AI 多智能体编排、攻击链图谱与回放、漏洞状态流转、系统设置
- 交付物：`LinkSec_AutoTest_AI_v3.3.0-UI1_功能演示demo.html`

### v3.3.0（2026-11-13）· 完整迭代 🚀

- 变更范围：后端 + 前端 + 文档
- 内容：补齐功能——资产管理、平台 RBAC（多用户/角色/登录）、人机协同审批（高危操作审批+回放执行）、机器人多通道接入、SQLite 持久化、漏洞状态流转、攻击链图谱与步骤回放、AI 多智能体编排（single/deep/plan-execute/supervisor）、报告导出（Markdown/HTML）
- 后端新增：`backend/ext_v3.py`、`storage.py`、`rbac.py`、`assets.py`、`approvals.py`、`bots.py`
- 前端新增页面：资产管理、机器人接入、审批中心、用户与角色、登录界面
- 说明：未包含 gov 网站阻止渗透功能（按需求排除）
- 交付物：`LinkSec_AutoTest_AI_v3.3.0.zip`、部署手册 docx（含附录 C）

### v3.2.1（基线版本）

- 变更范围：原始交付包
- 内容：Flask 后端（扫描引擎 + AI 分析）+ 全中文单页前端 + Kali/Docker 双部署方式
- 交付物：`LinkSec_AutoTest_AI_Deploy_1.zip`、产品说明V0.1.docx
