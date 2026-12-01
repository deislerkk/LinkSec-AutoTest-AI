# scripts/mcp_demo — v4.3.0 最小可复现示例

接入 `filesystem` MCP 服务器，演示**智能体端到端调用一个外部 MCP 工具**并输出证据记录（含门控拒绝演示）。全程使用内置 stub LLM，无需真实 LLM API Key。

## 前置条件

- bash、curl、node 22+、python3（含 flask）、Go 1.24+（go-sdk v1.4.0 要求；`deploy-go/install.sh` 可自动安装）

## 一键运行

```bash
bash scripts/mcp_demo/demo.sh
```

脚本自动完成：安装 filesystem MCP 服务器 → 生成 mcp.json（`fs` 启用 4 工具白名单，`locked-server` 设为 `enabled=false`）→ 构建并启动 goserver → 启动 stub LLM → 启动 Python 后端 → 创建智能体任务 → 输出结果与证据链 → 清理进程。

## 预期输出（关键摘录）

```
外部工具就绪数（应为 4）: 4
success: True | iterations: 3
--- tool_call ---
  tool: mcp__locked-server__read_file
  gated: True
  gate_reason: server 未启用（enabled=false）
  result: [门控拒绝] server 未启用（enabled=false）（调用未执行）
--- tool_call ---
  tool: mcp__fs__read_file
  external: True
  server: fs
  gated: False
  result: LINK_SEC_MCP_E2E_OK
== 攻击链证据链 agent-tools-evidence ==
- MCP locked-server/read_file（被门控拒绝） | gated=True | server 未启用（enabled=false） | …
- MCP fs/read_file | gated=False | LINK_SEC_MCP_E2E_OK
```

## 工作原理

1. **stub LLM**（`stub_llm.py`，纯标准库）按工具结果数分轮返回脚本化 tool_calls：先调用 `mcp__locked-server__read_file`（演示门控），再调用 `mcp__fs__read_file`（真实执行），最后输出汇总分析。
2. **goserver** 读取 `mcp.json`，以 stdio 方式拉起 filesystem MCP 服务器并缓存工具清单；`POST /api/tools/call` 执行调用，`enabled=false` 的 server 在 `Manager.Call` 中被确定性门控（拒绝原因随 meta 返回）。
3. **Python 后端** 的 agent 循环（`_real_agent`）动态合并外部工具 schema，`mcp__*` 调用经 Go 网关转发；每次调用（含被门控拒绝）的元数据写入 tool_calls，并同步追加攻击链证据链 `agent-tools-evidence`。

## 文件说明

| 文件 | 说明 |
|---|---|
| `demo.sh` | 一键演示脚本 |
| `stub_llm.py` | OpenAI 兼容桩 LLM（演示专用，无任何第三方依赖） |
| `mcp.filesystem.example.json` | mcp.json 配置模板（fs 启用 / locked-server 禁用 / http 示例） |

日志与运行数据保留在 `scripts/mcp_demo/data/`（go.log / stub.log / py.log / go.db / py.db / tool_results/）。
