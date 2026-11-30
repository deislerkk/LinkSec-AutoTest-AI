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
VER="${VER:-v4.0.0}"

echo "[1/5] 安装 Go 工具链（构建期需要，运行期无需）…"
if ! command -v go >/dev/null 2>&1; then
  apt-get update -qq
  apt-get install -y -qq golang-go >/dev/null
fi

echo "[2/5] 创建服务用户与目录…"
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --home "$APP_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
fi
mkdir -p "$APP_DIR" /var/lib/linksec-go

echo "[3/5] 构建单二进制（CGO_ENABLED=0，纯静态）…"
cd "$SRC_DIR/goserver"
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$APP_DIR/linksec-go" ./cmd/linksec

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
