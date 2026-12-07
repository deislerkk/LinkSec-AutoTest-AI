#!/usr/bin/env bash
# LinkSec·AutoTest AI — 一键发布（v3.9.0 make release 管线）
#
# 用法：
#   ./scripts/release.sh v3.9.0            # 标记版本 → 打包 → 生成手册 → 提交 + 打 tag
#   ./scripts/release.sh v3.9.0 --push     # 额外推送 main 与 tag 到 origin
#
# 说明：
#   · 自动更新 Go 健康检查、前端与 README 中的版本标记
#   · 打包 LinkSec_AutoTest_AI_<版本>.zip（排除 .git/数据/环境文件）
#   · 若本机有 node+docx 库，同步重生成部署手册 docx
#   · 演示 demo 由迭代流程单独交付，不在本脚本范围内
set -euo pipefail

VERSION="${1:?用法: ./scripts/release.sh vX.Y.Z [--push]}"
PUSH=0
[[ "${2:-}" == "--push" ]] && PUSH=1

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DOT="${VERSION#v}"          # v3.9.0 -> 3.9.0
cd "$ROOT"

if [[ -n "$(git status --porcelain)" ]]; then
  echo "[release] 存在未提交变更，请先提交或清理后再发布。" >&2
  exit 1
fi

echo "[1/5] 更新版本标记 → ${VERSION} …"
python3 - "$DOT" <<'PY'
import sys
dot = sys.argv[1]

# 前端
p = 'frontend/public/index.html'
h = open(p, encoding='utf-8', newline='').read()
import re
h = re.sub(r'<div class="logo-badge">v[^<]*</div>', f'<div class="logo-badge">v{dot}</div>', h, count=1)
h = re.sub(r"\['版本','v[^']*'\]", f"['版本','v{dot}']", h, count=1)
open(p, 'w', encoding='utf-8', newline='').write(h)

# Go 后端 health 版本
p = 'goserver/internal/httpapi/handlers.go'
h = open(p, encoding='utf-8', newline='').read()
h = re.sub(r'"version": "[^"]*"', f'"version": "{dot}"', h, count=1)
open(p, 'w', encoding='utf-8', newline='').write(h)

# README 当前版本行（仅替换行内内容，保留引用块前缀）
p = 'README.md'
h = open(p, encoding='utf-8', newline='').read()
h = re.sub(r'当前版本.*?(?=\n)', f'当前版本**：`v{dot}`（Go 单一后端 + API 契约夹具） · `v{dot}`（界面） — 见 CHANGELOG', h, count=1)
open(p, 'w', encoding='utf-8', newline='').write(h)

# v3.12（KB-04）：Ubuntu 测试版安装脚本 VER 行同步（service 文案版本注入）
p = 'deploy-ubuntu/install-test.sh'
h = open(p, encoding='utf-8', newline='').read()
h = re.sub(r'VER="\$\{VER:-v[^"]*"', f'VER="${{VER:-v{dot}}}"', h, count=1)
open(p, 'w', encoding='utf-8', newline='').write(h)
print(f'  版本标记已更新为 v{dot}')
PY

echo "[2/5] 打包部署包 …"
python3 scripts/package.py "$VERSION"

echo "[3/5] 生成部署手册 docx …"
if command -v node >/dev/null 2>&1 && node -e "require('docx')" >/dev/null 2>&1; then
  mkdir -p docs/部署手册
  node scripts/generate_deploy_doc.js "docs/部署手册/LinkSec_AutoTest_AI_部署手册.docx"
  echo "  手册已生成：docs/部署手册/LinkSec_AutoTest_AI_部署手册.docx"
else
  echo "  [跳过] 未安装 node/docx 库，手册请手动生成"
fi

echo "[4/5] 提交并打 tag …"
git add -A
git commit -m "release: ${VERSION}" || echo "  （无变更可提交）"
git tag "$VERSION"

if [[ "$PUSH" == "1" ]]; then
  echo "[5/5] 推送 …"
  git push origin main
  git push origin "$VERSION"
  echo "  ✅ 已推送；GitHub Actions 将自动生成 Release"
else
  echo "[5/5] 跳过推送（如需推送执行：git push origin main && git push origin $VERSION）"
fi

echo ""
echo "✅ 发布完成：${VERSION}"
echo "   部署包：LinkSec_AutoTest_AI_${VERSION}.zip"
