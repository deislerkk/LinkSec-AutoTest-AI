# scripts/mcp_demo — 最小可复现示例

接入 `filesystem` MCP 服务器，演示 Go 后端**直接调用一个外部 MCP 工具**并输出独立工具证据（含门控拒绝演示）。不需要真实 LLM API Key。

## 前置条件

- bash、curl、node 22+、Go 1.24+（go-sdk v1.4.0 要求；`deploy-go/install.sh` 可自动安装）

## 一键运行

```bash
bash scripts/mcp_demo/demo.sh
```

脚本自动完成：安装 filesystem MCP 服务器 → 生成 mcp.json（`fs` 启用 4 工具白名单，`locked-server` 设为 `enabled=false`）→ 构建并启动 goserver → 管理员登录 → 经 `POST /api/tools/call` 调用两个外部工具 → 查询 `/api/tools/evidence` 证据 → 清理进程。

## 预期输出（关键摘录）

```
外部工具就绪数（应为 4）: 4
{
  "gated": true,
  "gate_reason": "server 未启用（enabled=false）",
  "content": ""
}
{
  "gated": false,
  "content": "LINK_SEC_MCP_E2E_OK",
  "elapsed_ms": 12
}
== 工具证据（独立记录，可按 conversation_id 查询）==
- mcp__locked-server__read_file | gated=true | server 未启用（enabled=false） | [门控拒绝] server 未启用（enabled=false）
- mcp__fs__read_file | gated=false |  | LINK_SEC_MCP_E2E_OK
```

## 工作原理

1. **goserver** 读取 `mcp.json`，以 stdio 方式拉起 filesystem MCP 服务器并缓存工具清单；`POST /api/tools/call` 是唯一执行入口。
2. `enabled=false` 的 server 在 MCP 适配器中被确定性门控，拒绝原因随 `meta.gate_reason` 返回，调用不会执行。
3. 每次调用（含被拒绝）都经 `tools.Invoker` 写入独立的 `tool_evidence` 记录，可经 `/api/tools/evidence` 按会话/工具/门控状态查询。

## 文件说明

| 文件 | 说明 |
|---|---|
| `demo.sh` | 一键演示脚本（Go 单一后端，无 Python 依赖） |
| `mcp.filesystem.example.json` | mcp.json 配置模板（fs 启用 / locked-server 禁用 / http 示例） |

日志与运行数据保留在 `scripts/mcp_demo/data/`（go.log / go.db / tool_results/）。
