# LinkSec·AutoTest AI — Go 后端（v4.0.0）

Go 化 + Postgres 合并里程碑的实现。与 Python 版 API 契约对齐（前端零改动），支持双后端并存迁移。

## 快速开始

```bash
cd goserver
go build -o linksec-go ./cmd/linksec
LINKSEC_GO_ADDR=127.0.0.1:15001 ./linksec-go     # 测试版 15001，与 Python 版 15000 并存
```

生产部署：`sudo bash deploy-go/install.sh`（单二进制 + systemd，无 venv/gunicorn）。

## 配置（环境变量）

| 变量 | 默认 | 说明 |
|------|------|------|
| LINKSEC_GO_ADDR | 127.0.0.1:15001 | 监听地址（替换 Python 版时改 15000） |
| LINKSEC_PG_DSN | 空 | **存在则使用 Postgres**，否则 SQLite（`LINKSEC_DB` 路径） |
| LINKSEC_DB | ./data/linksec-go.db | SQLite 文件；可与 Python 版 linksec.db 直接互读 |
| LINKSEC_SECRET | 自动生成并持久化 | token 签名密钥 |
| LLM_PROVIDER / LLM_MODEL / LLM_API_KEY / LLM_BASE_URL / LLM_THINKING | — | 与 Python 版 v3.9+ 一致 |

## 结构

```
goserver/
├── cmd/linksec/          入口（信号处理/优雅退出）
└── internal/
    ├── config/           环境配置
    ├── store/            存储抽象：SQLite（与 Python linksec.db 同构）/ Postgres（pgx）
    ├── model/            核心数据结构（User/Role/Scan/Vuln…）
    ├── rbac/             无状态签名 token / scrypt / 权限目录 / 角色 CRUD / gate 中间件
    ├── scanner/          扫描引擎（5 配置 8 阶段，v3.12 语义：tools_used/skipped/warnings/failed）
    ├── report/           报告导出（md/html/docx(最小 OOXML)/pdf(图片式+系统 CJK 字体)）
    └── httpapi/          路由与状态装配（114 路由，与 Python 版契约对齐）
```

## 与 Python 版的已知差异（v4.0.0 备案）

1. **收敛守卫顺序**：终端/C2/WebShell 关闭时 Go 版直接 403；Python 版审批钩子先生成 202 审批单（函数内守卫后置）。Go 版语义更合理（收敛功能不产生审批单）。
2. **PDF 中文渲染**：Go 版为图片式 PDF，运行时发现系统 CJK 字体（Noto Sans CJK / 文泉驿等，含 TTC 首字体提取）；无字体时以 ASCII 占位渲染（仍为有效 PDF）。Kali/Ubuntu 部署安装 fonts-noto-cjk 即获完整中文。
3. **mock AI**：Go 版 mock 分析为关键词式模板（对齐 Python mock 风格），真实 LLM 接入（openai_compatible/anthropic）在后续迭代补齐。

## 验收（契约对照）

双后端同时启动（Python 15000 / Go 15001），31 项 GET + 10 项写操作契约对照全部一致；审批流、扫描 failed 语义、改密吊销、报告四格式导出（docx 合法 OOXML、pdf 经 pypdf 校验）均实测通过。
