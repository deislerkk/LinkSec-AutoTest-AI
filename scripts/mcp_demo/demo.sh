#!/usr/bin/env bash
# scripts/mcp_demo/demo.sh — v4.3.0 最小可复现示例：
# 接入 filesystem MCP 服务器，智能体端到端调用一次外部工具并输出证据记录。
# 无需真实 LLM API Key（内置 stub LLM）；需要：bash、node 22+、python3（flask）、go 1.24+、curl。
set -u

DEMO_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$DEMO_DIR/../.." && pwd)"
GO_ADDR="${LINKSEC_GO_ADDR:-127.0.0.1:15001}"
PY_ADDR="${LINKSEC_PY_ADDR:-127.0.0.1:15000}"
STUB_PORT=15999
INTERNAL_TOKEN="demo-internal-token"

echo "== 环境检查 =="
command -v node >/dev/null || { echo "缺少 node（22+）"; exit 1; }
command -v python3 >/dev/null || { echo "缺少 python3"; exit 1; }
python3 -c "import flask" 2>/dev/null || { echo "缺少 flask：pip install flask"; exit 1; }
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
(cd "$REPO_ROOT/goserver" && GOTOOLCHAIN=local go build -o "$DEMO_DIR/data/linksec-go" ./cmd/linksec) || exit 1

echo "== 启动 goserver（日志 data/go.log）=="
cd "$DEMO_DIR"
LINKSEC_DB="$DEMO_DIR/data/go.db" LINKSEC_SECRET=demo-secret \
LINKSEC_INTERNAL_TOKEN="$INTERNAL_TOKEN" \
LINKSEC_MCP_CONFIG="$DEMO_DIR/mcp.json" \
LINKSEC_GO_ADDR="$GO_ADDR" \
"$DEMO_DIR/data/linksec-go" > data/go.log 2>&1 &
GO_PID=$!

echo "== 启动 stub LLM（:$STUB_PORT）=="
python3 "$DEMO_DIR/stub_llm.py" "$DEMO_DIR/fsroot/evidence/probe.txt" $STUB_PORT > data/stub.log 2>&1 &
STUB_PID=$!

for i in $(seq 1 60); do
  EXT=$(curl -s "http://$GO_ADDR/api/tools" -H "X-LinkSec-Internal: $INTERNAL_TOKEN" \
    | python3 -c "import sys,json;d=json.load(sys.stdin);print(len(d.get('external') or []))" 2>/dev/null)
  [ "$EXT" = "4" ] && break
  sleep 0.5
done
echo "外部工具就绪数（应为 4）: $EXT"

echo "== 启动 Python 后端（LLM 指向 stub → 真实 agent 循环）=="
(cd "$REPO_ROOT/backend" && \
 LINKSEC_DB="$DEMO_DIR/data/py.db" LINKSEC_INTERNAL_TOKEN="$INTERNAL_TOKEN" \
 LINKSEC_GO_URL="http://$GO_ADDR" \
 LLM_PROVIDER=openai_compatible LLM_API_KEY=stub-key \
 LLM_BASE_URL="http://127.0.0.1:$STUB_PORT/v1" LLM_MODEL=stub-model \
 python3 -c "
import app
app.app.run(host='127.0.0.1', port=${PY_ADDR##*:}, debug=False, threaded=True)
") > data/py.log 2>&1 &
PY_PID=$!

for i in $(seq 1 60); do curl -s -o /dev/null "http://$PY_ADDR/api/health" && break; sleep 0.5; done

TOKEN=$(curl -s -X POST "http://$PY_ADDR/api/auth/login" -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"admin123"}' \
  | python3 -c "import sys,json;print(json.load(sys.stdin).get('token',''))")

echo "== 创建智能体任务（agent 将真实调用外部 MCP 工具）=="
curl -s -X POST "http://$PY_ADDR/api/ai/agent" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"goal":"对 10.0.0.99 进行 MCP 外部工具联调验证（读取证据文件）","max_iters":20}' \
  | python3 -c "
import sys, json
r = json.load(sys.stdin)
print('success:', r.get('success'), '| iterations:', r.get('iterations'))
for c in r.get('tool_calls', []):
    print('--- tool_call ---')
    for k in ('tool', 'external', 'server', 'tool_name', 'gated', 'gate_reason', 'elapsed_ms', 'args_summary'):
        if k in c:
            print('  %s: %s' % (k, c[k]))
    print('  result:', str(c.get('result'))[:150])
print('analysis:', (r.get('analysis') or '')[:180])
"

echo "== 攻击链证据链 agent-tools-evidence =="
curl -s "http://$GO_ADDR/api/chains/agent-tools-evidence" -H "X-LinkSec-Internal: $INTERNAL_TOKEN" \
  | python3 -c "
import sys, json
d = json.load(sys.stdin)
g = (d.get('chain') or d).get('graph', {})
for n in g.get('nodes', []):
    print('- %s | gated=%s | %s | %s' % (n.get('label'), n.get('gated'), n.get('gate_reason') or '', str(n.get('result_summary'))[:70]))
"

echo "== 日志摘录（goserver）=="
grep mcpclient data/go.log | head -5

kill $GO_PID $STUB_PID $PY_PID 2>/dev/null
sleep 1
echo "== 演示完成（日志与数据库保留在 $DEMO_DIR/data/）=="
