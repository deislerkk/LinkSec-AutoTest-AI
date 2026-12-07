#!/usr/bin/env bash
# scripts/mcp_demo/demo.sh — 最小可复现示例：
# 接入 filesystem MCP 服务器，通过 Go 工具调用器执行一次外部工具并查询证据。
# 不需要真实 LLM API Key；需要：bash、node 22+、Go 1.24+、curl。
set -u

DEMO_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$DEMO_DIR/../.." && pwd)"
GO_ADDR="${LINKSEC_GO_ADDR:-127.0.0.1:15001}"
CONV="mcp-demo-$$"

echo "== 环境检查 =="
command -v node >/dev/null || { echo "缺少 node（22+）"; exit 1; }
command -v curl >/dev/null || { echo "缺少 curl"; exit 1; }
if ! command -v go >/dev/null 2>&1 || \
   [ "$(printf '%s\n%s\n' "$(go version | awk '{print $3}' | sed 's/^go//')" "1.24.0" | sort -V | head -1)" != "1.24.0" ]; then
  echo "需要 Go 1.24+（go-sdk v1.4.0 要求）；可用 deploy-go/install.sh 自动安装"; exit 1
fi

cd "$DEMO_DIR"
rm -rf fsroot data && mkdir -p fsroot/evidence data/tool_results
echo "LINK_SEC_MCP_E2E_OK" > fsroot/evidence/probe.txt

echo "== 安装 filesystem MCP 服务器（本地 node_modules）=="
[ -f node_modules/@modelcontextprotocol/server-filesystem/dist/index.js ] || \
  npm install @modelcontextprotocol/server-filesystem --no-audit --no-fund >/dev/null

echo "== 生成 mcp.json（fs 启用 + locked-server 禁用）=="
FS_DIST="$DEMO_DIR/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js"
cat > mcp.json <<EOF
{
  "max_calls_per_session": 50,
  "call_timeout_seconds": 30,
  "result_dir": "$DEMO_DIR/data/tool_results",
  "servers": [
    {"name": "fs", "transport": "stdio", "command": "node",
     "args": ["$FS_DIST", "$DEMO_DIR/fsroot"],
     "enabled": true,
     "tools_allowlist": ["read_file", "list_directory", "write_file", "search_files"]},
    {"name": "locked-server", "transport": "stdio", "command": "node",
     "args": ["$FS_DIST", "$DEMO_DIR/fsroot"],
     "enabled": false, "tools_allowlist": ["read_file"]}
  ]
}
EOF

echo "== 构建 goserver =="
(cd "$REPO_ROOT/goserver" && GOTOOLCHAIN=local CGO_ENABLED=0 go build -o "$DEMO_DIR/data/linksec-go" ./cmd/linksec) || exit 1

echo "== 启动 goserver（日志 data/go.log）=="
LINKSEC_DB="$DEMO_DIR/data/go.db" LINKSEC_SECRET=demo-secret \
LINKSEC_MCP_CONFIG="$DEMO_DIR/mcp.json" \
LINKSEC_GO_ADDR="$GO_ADDR" LINKSEC_FLUSH_MS=100 \
"$DEMO_DIR/data/linksec-go" > data/go.log 2>&1 &
GO_PID=$!
trap 'kill $GO_PID 2>/dev/null; wait $GO_PID 2>/dev/null' EXIT

echo "== 管理员登录 =="
for i in $(seq 1 60); do
  TOKEN=$(curl -s -X POST "http://$GO_ADDR/api/auth/login" -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"admin123"}' \
    | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{console.log(JSON.parse(s).token||"")}catch{console.log("")}})')
  [ -n "$TOKEN" ] && break
  sleep 0.5
done
[ -n "$TOKEN" ] || { echo "登录失败"; tail -20 data/go.log; exit 1; }

for i in $(seq 1 60); do
  EXT=$(curl -s "http://$GO_ADDR/api/tools" -H "Authorization: Bearer $TOKEN" \
    | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{console.log((JSON.parse(s).external||[]).length)}catch{console.log(0)}})')
  [ "$EXT" = "4" ] && break
  sleep 0.5
done
echo "外部工具就绪数（应为 4）: $EXT"

call_tool() {
  local name="$1" args="$2"
  curl -s -X POST "http://$GO_ADDR/api/tools/call" \
    -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d "{\"name\":\"$name\",\"args\":$args,\"conversation_id\":\"$CONV\"}"
}

echo "== 调用被禁用的 server（应确定性门控，不执行）=="
call_tool "mcp__locked-server__read_file" "{\"path\":\"$DEMO_DIR/fsroot/evidence/probe.txt\"}" \
  | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const r=JSON.parse(s);console.log(JSON.stringify({gated:r.meta?.gated,gate_reason:r.meta?.gate_reason,content:r.content},null,2))})'

echo "== 调用启用的 server（真实执行）=="
call_tool "mcp__fs__read_file" "{\"path\":\"$DEMO_DIR/fsroot/evidence/probe.txt\"}" \
  | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const r=JSON.parse(s);console.log(JSON.stringify({gated:r.meta?.gated,content:r.content,elapsed_ms:r.meta?.elapsed_ms},null,2))})'

echo "== 工具证据（独立记录，可按 conversation_id 查询）=="
curl -s "http://$GO_ADDR/api/tools/evidence?conversation_id=$CONV" \
  -H "Authorization: Bearer $TOKEN" \
  | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const r=JSON.parse(s);for(const e of (r.data||[])){console.log(`- ${e.name} | gated=${e.gated} | ${e.gate_reason||""} | ${String(e.result_summary).slice(0,80)}`)}})'

echo "== 日志摘录（goserver）=="
grep -E "mcpclient|tools" data/go.log | head -5

echo "== 演示完成（日志与数据库保留在 $DEMO_DIR/data/）=="
