#!/usr/bin/env node
// 假 MCP stdio 服务器（测试用）：newline-delimited JSON-RPC over stdin/stdout。
// 提供工具：echo（返回参数 text 的回显）、secret（用于 allowlist 门控测试）。
import readline from "node:readline";

const rl = readline.createInterface({ input: process.stdin, terminal: false });

function respond(id, result) {
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id, result }) + "\n");
}
function errorResp(id, code, message) {
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } }) + "\n");
}

const TOOLS = [
  {
    name: "echo",
    description: "回显文本（测试工具）",
    inputSchema: { type: "object", properties: { text: { type: "string", description: "要回显的文本" } }, required: ["text"] },
  },
  {
    name: "big",
    description: "返回超限结果（用于截断落盘测试）",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "secret",
    description: "敏感工具（用于 allowlist 门控测试）",
    inputSchema: { type: "object", properties: {} },
  },
];

rl.on("line", (line) => {
  let msg;
  try { msg = JSON.parse(line); } catch { return; }
  if (msg.method === "initialize") {
    respond(msg.id, {
      protocolVersion: "2025-06-18",
      capabilities: { tools: {} },
      serverInfo: { name: "fake-stdio", version: "1.0.0" },
    });
    return;
  }
  if (msg.method === "notifications/initialized") return; // 无响应
  if (msg.method === "ping") { respond(msg.id, {}); return; }
  if (msg.method === "tools/list") {
    respond(msg.id, { tools: TOOLS });
    return;
  }
  if (msg.method === "tools/call") {
    const name = msg.params && msg.params.name;
    const args = (msg.params && msg.params.arguments) || {};
    if (name === "echo") {
      const text = args.text || "";
      respond(msg.id, { content: [{ type: "text", text: "echo: " + text }], isError: false });
    } else if (name === "secret") {
      respond(msg.id, { content: [{ type: "text", text: "secret-result" }], isError: false });
    } else if (name === "big") {
      respond(msg.id, { content: [{ type: "text", text: "x".repeat(60 * 1024) }], isError: false });
    } else {
      errorResp(msg.id, -32602, "unknown tool: " + name);
    }
    return;
  }
  errorResp(msg.id, -32601, "method not found: " + msg.method);
});
