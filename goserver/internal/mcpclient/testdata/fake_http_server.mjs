#!/usr/bin/env node
// 假 MCP streamable HTTP 服务器（测试用）：POST /mcp 处理 JSON-RPC（SSE 响应），
// GET 保持独立 SSE 流（客户端通知通道），DELETE 结束会话。
import http from "node:http";

const SESSION_ID = "test-session";
const TOOLS = [
  {
    name: "echo",
    description: "回显文本（测试工具）",
    inputSchema: { type: "object", properties: { text: { type: "string" } }, required: ["text"] },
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

function handle(msg) {
  const id = msg.id;
  const resp = (result) => ({ jsonrpc: "2.0", id, result });
  const err = (code, message) => ({ jsonrpc: "2.0", id, error: { code, message } });
  switch (msg.method) {
    case "initialize":
      return resp({
        protocolVersion: "2025-06-18",
        capabilities: { tools: {} },
        serverInfo: { name: "fake-http", version: "1.0.0" },
      });
    case "notifications/initialized":
      return null;
    case "ping":
      return resp({});
    case "tools/list":
      return resp({ tools: TOOLS });
    case "tools/call": {
      const name = msg.params && msg.params.name;
      const args = (msg.params && msg.params.arguments) || {};
      if (name === "echo") return resp({ content: [{ type: "text", text: "echo: " + (args.text || "") }], isError: false });
      if (name === "secret") return resp({ content: [{ type: "text", text: "secret-result" }], isError: false });
      if (name === "big") return resp({ content: [{ type: "text", text: "x".repeat(60 * 1024) }], isError: false });
      return err(-32602, "unknown tool: " + name);
    }
    default:
      return err(-32601, "method not found: " + msg.method);
  }
}

const server = http.createServer((req, res) => {
  res.setHeader("Mcp-Session-Id", SESSION_ID);
  if (req.method === "GET") {
    // 独立 SSE 流：保持连接，供服务端通知（测试中不发消息）
    res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache", Connection: "keep-alive" });
    // 立即写一个注释事件：Node 直到首次 write 才 flush 响应头，
    // 否则客户端会等 15s 的 keepalive 才拿到 SSE 响应头。
    res.write(": connected\n\n");
    const keep = setInterval(() => res.write(": keepalive\n\n"), 15000);
    req.on("close", () => clearInterval(keep));
    return;
  }
  if (req.method === "DELETE") {
    res.writeHead(200).end();
    return;
  }
  if (req.method !== "POST" || !req.url.startsWith("/mcp")) {
    res.writeHead(404).end();
    return;
  }
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    let msg;
    try { msg = JSON.parse(body); } catch {
      res.writeHead(400).end();
      return;
    }
    const out = handle(msg);
    if (out === null) {
      // 通知（如 notifications/initialized）：202 无 body
      res.writeHead(202).end();
      return;
    }
    res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache" });
    res.write("event: message\ndata: " + JSON.stringify(out) + "\n\n");
    res.end();
  });
});
server.listen(9000, "127.0.0.1", () => console.log("fake-http-mcp listening on 9000"));
