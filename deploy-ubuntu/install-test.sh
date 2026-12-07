#!/usr/bin/env bash
# LinkSec·AutoTest AI — Ubuntu 22.04/24.04 原生测试版安装（Go 单一后端）
# 测试前端 18080 / 后端 127.0.0.1:15000，与正式版同机共存。
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "请以 root 运行：sudo bash deploy-ubuntu/install-test.sh" >&2
  exit 1
fi

SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR=/opt/linksec-test
WEB_DIR=/var/www/linksec-test
DATA_DIR=/var/lib/linksec-test
SERVICE_USER=linksec-test
VER="${VER:-v4.3.0}"

GO_VER_MIN=1.24.4
GO_TARBALL=go1.24.4.linux-amd64.tar.gz
GO_TARBALL_SHA256=77e5da33bb72aeaef1ba4418b6fe511bc4d041873cbf82e5aa6318740df98717

echo "[1/8] 安装 Ubuntu 基础依赖…"
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  nginx rsync curl ca-certificates nmap masscan nikto hydra \
  whatweb gobuster smbclient dnsutils net-tools
# 不同 Ubuntu 版本的软件包可用性不同，以下工具尽力安装；缺失时平台自动跳过对应阶段。
for pkg in enum4linux nuclei fonts-noto-cjk; do
  apt-get install -y --no-install-recommends "$pkg" >/dev/null 2>&1 || \
    echo "[提示] Ubuntu 源中无 $pkg，已跳过（不影响其余功能）"
done

echo "[2/8] 检查 Go 工具链（构建需要 Go ≥ ${GO_VER_MIN}，运行期无需）…"
need_go() {
  command -v go >/dev/null 2>&1 || return 1
  local have want
  have=$(go version | awk '{print $3}' | sed 's/^go//')
  want=$GO_VER_MIN
  [ "$(printf '%s\n%s\n' "$have" "$want" | sort -V | head -1)" = "$want" ] || return 1
}
if ! need_go; then
  echo "  当前 Go 不满足要求，下载官方 go${GO_VER_MIN} 工具链（SHA256 校验）…"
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

if ! id "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --home "$APP_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
fi

# 保留数据目录；应用代码覆盖更新
echo "[3/8] 构建 Go 后端到 $APP_DIR…"
mkdir -p "$APP_DIR" "$WEB_DIR" "$DATA_DIR"
cd "$SRC_DIR/goserver"
GOTOOLCHAIN=local CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$APP_DIR/linksec-go" ./cmd/linksec
# v4.x：前端为 web/（HeroUI v3 + Vite），优先部署构建产物 web/dist；
# 若未构建则回退到旧单文件前端，保证安装脚本仍可用。
if [[ -d "$SRC_DIR/web/dist" ]]; then
  rsync -a --delete "$SRC_DIR/web/dist/" "$WEB_DIR/"
else
  echo "[提示] 未找到 web/dist，回退部署旧版 frontend/public。请先在仓库根目录执行 (cd web && npm ci && npm run build)。"
  rsync -a --delete "$SRC_DIR/frontend/public/" "$WEB_DIR/"
fi

chown -R "$SERVICE_USER:$SERVICE_USER" "$APP_DIR" "$DATA_DIR"
chmod -R a+rX "$WEB_DIR"

# 独立测试环境变量；首次安装创建，后续不覆盖 API Key。
echo "[4/8] 写入测试环境配置…"
if [[ ! -f /etc/linksec-test.env ]]; then
  cat >/etc/linksec-test.env <<'EOF'
# LinkSec 测试版环境配置
LINKSEC_GO_ADDR=127.0.0.1:15000
LINKSEC_DB=/var/lib/linksec-test/linksec-test.db
# LINKSEC_SECRET=change-me
LINKSEC_CORS_ORIGINS=
LINKSEC_SSRF_ALLOW_PRIVATE=
# LLM_PROVIDER/LLM_MODEL/LLM_API_KEY/LLM_BASE_URL/LLM_THINKING
EOF
  chmod 600 /etc/linksec-test.env
fi

sed "s/__VERSION__/${VER}/" "$SRC_DIR/deploy-ubuntu/linksec-test.service" > /etc/systemd/system/linksec-test.service
chmod 0644 /etc/systemd/system/linksec-test.service
install -m 0644 "$SRC_DIR/deploy-ubuntu/nginx-linksec-test.conf" /etc/nginx/sites-available/linksec-test.conf
ln -sfn /etc/nginx/sites-available/linksec-test.conf /etc/nginx/sites-enabled/linksec-test.conf

echo "[5/8] 校验 Nginx 配置…"
nginx -t

echo "[6/8] 启动测试后端（15000）与 Nginx（18080）…"
systemctl daemon-reload
systemctl enable --now linksec-test.service
systemctl enable --now nginx
systemctl reload nginx

# 如果 UFW 已启用则放行测试前端端口。
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q '^Status: active'; then
  ufw allow 18080/tcp comment 'LinkSec beta test frontend' >/dev/null
fi

echo "[7/8] 健康检查…"
for _ in $(seq 1 30); do
  curl -fsS http://127.0.0.1:15000/api/health >/dev/null && break
  sleep 1
done
curl -fsS http://127.0.0.1:15000/api/health || {
  systemctl status --no-pager linksec-test.service || true
  exit 1
}

echo "[8/8] 安装完成"
echo "测试前端：http://<Ubuntu服务器IP>:18080"
echo "测试后端：127.0.0.1:15000（仅本机监听）"
echo "正式版端口 80/5000 未修改，可同机共存。"
echo "环境配置：sudo nano /etc/linksec-test.env"
