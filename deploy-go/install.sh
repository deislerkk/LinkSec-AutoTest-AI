#!/usr/bin/env bash
# LinkSec·AutoTest AI v4.0.0 (Go) — 单二进制部署（Ubuntu/Kali 通用）
# 与 Python 版并存：默认 127.0.0.1:15001（LINKSEC_GO_ADDR），生产切换 15000 即可。
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "请以 root 运行：sudo bash deploy-go/install.sh" >&2
  exit 1
fi

SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR=/opt/linksec-go
SERVICE_USER=linksec-go
VER="${VER:-v4.3.0}"

GO_VER_MIN=1.24.4
GO_TARBALL=go1.24.4.linux-amd64.tar.gz
GO_TARBALL_SHA256=77e5da33bb72aeaef1ba4418b6fe511bc4d041873cbf82e5aa6318740df98717

echo "[1/5] 检查 Go 工具链（v4.3.0 起构建需要 Go ≥ ${GO_VER_MIN}，运行期无需）…"
need_go() {
  command -v go >/dev/null 2>&1 || return 1
  local have want
  have=$(go version | awk '{print $3}' | sed 's/^go//')
  want=$GO_VER_MIN
  [ "$(printf '%s\n%s\n' "$have" "$want" | sort -V | head -1)" = "$want" ] || return 1
}
if ! need_go; then
  echo "  当前 Go 不满足要求，下载官方 go${GO_VER_MIN} 工具链（SHA256 校验）…"
  apt-get update -qq
  command -v curl >/dev/null 2>&1 || apt-get install -y -qq curl >/dev/null
  command -v sha256sum >/dev/null 2>&1 || apt-get install -y -qq coreutils >/dev/null
  cd /tmp
  curl -fsSL -o "$GO_TARBALL" "https://dl.google.com/go/$GO_TARBALL"
  echo "$GO_TARBALL_SHA256  $GO_TARBALL" | sha256sum -c - >/dev/null
  rm -rf /opt/go && mkdir -p /opt/go
  tar -C /opt/go --strip-components=1 -xzf "$GO_TARBALL"
  export PATH=/opt/go/bin:$PATH
  go version
fi

echo "[2/5] 创建服务用户与目录…"
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --home "$APP_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
fi
mkdir -p "$APP_DIR" /var/lib/linksec-go

echo "[3/5] 构建单二进制（CGO_ENABLED=0，纯静态）…"
cd "$SRC_DIR/goserver"
GOTOOLCHAIN=local CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$APP_DIR/linksec-go" ./cmd/linksec

echo "[4/5] 生成配置与服务…"
cat > /etc/linksec-go.env <<'EOF'
# LinkSec Go 后端环境配置
# 监听地址（测试版 15001；替换 Python 版时改为 127.0.0.1:15000）
LINKSEC_GO_ADDR=127.0.0.1:15001
# 生产：Postgres DSN（存在则使用 Postgres，否则 SQLite）
# LINKSEC_PG_DSN=postgres://linksec:pass@127.0.0.1:5432/linksec
LINKSEC_DB=/var/lib/linksec-go/linksec-go.db
# token 签名密钥（不设置则首次启动生成并持久化到 DB）
# LINKSEC_SECRET=change-me
# 内部服务令牌（Python 版后端转发外部 MCP 工具调用时使用，须与 Python 侧一致）
# LINKSEC_INTERNAL_TOKEN=change-me
# MCP 客户端配置（可选；缺省无 MCP 能力，平台行为不变）
# LINKSEC_MCP_CONFIG=/opt/linksec-go/mcp.json
# LLM 供应商（与 Python 版一致：LLM_PROVIDER/LLM_MODEL/LLM_API_KEY/LLM_BASE_URL/LLM_THINKING）
EOF
chmod 600 /etc/linksec-go.env

sed "s/__VERSION__/${VER}/" "$SRC_DIR/deploy-go/linksec-go.service" > /etc/systemd/system/linksec-go.service
chmod 0644 /etc/systemd/system/linksec-go.service
systemctl daemon-reload
systemctl enable --now linksec-go.service

echo "[5/5] 校验…"
sleep 1
curl -sf http://127.0.0.1:15001/api/health && echo && echo "✅ LinkSec Go 后端安装完成（单二进制，无 venv/gunicorn）"
