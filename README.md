# LinkSec·AutoTest AI
## 自动化渗透测试平台 — Kali Linux 部署指南

> **当前版本**：`v4.5.2`（Go 单一后端 + API 契约夹具，治理深模块 + 记录集合 + 诚实用量） · `v4.5.2`（界面标记） — 见 CHANGELOG
>
> **部署**：Go 单二进制（推荐）或 Docker；Ubuntu 测试版前端 18080 / 后端 127.0.0.1:15000。
>
> **重要声明**：本平台仅供授权渗透测试使用。请确保已取得目标系统的书面授权，非法扫描可能违反法律法规。

---

## 一、项目结构

```
linksec/
├── goserver/               # 唯一执行后端（Go 单二进制）
│   ├── cmd/linksec/        # 入口（信号处理/优雅退出）
│   └── internal/           # config/state/store/rbac/scanner/tools/mcpclient/report/httpapi
├── contract/               # API 契约夹具：路由清单 + 样例响应，不含实现
├── web/                    # 当前前端（HeroUI React v3 + Vite + Tailwind v4）
│   ├── src/                # 控制台页面、共享组件与状态层
│   └── README.md
├── frontend/
│   └── public/index.html   # 旧版单文件前端（遗留，仅回退用）
├── docker/
│   ├── Dockerfile.frontend # 生产前端镜像（web/ → Nginx）
│   ├── nginx.conf          # Docker 部署配置
│   └── nginx-local.conf    # 本机直接部署配置
├── deploy-go/              # 单二进制 + systemd 安装
├── docker-compose.yml
├── .env.example
└── README.md
```

> 后端只有一个可执行实现：`goserver/`。`contract/` 只保存 API 契约数据，
> 供测试防止路由与响应漂移；它没有 handler、存储或治理规则。

---

## 二、方式一：直接在 Kali Linux 上部署（推荐）

### 前置要求
- Kali Linux 2023.x 或更新版本
- 构建期 Go 1.24+（运行期只需纯静态二进制）
- root 权限（nmap SYN 扫描需要）

### 步骤

```bash
# 1. 安装工具链（Kali 通常已自带大部分）
sudo apt update && sudo apt install -y \
    nmap masscan nikto hydra enum4linux whatweb \
    gobuster smbclient curl nuclei nginx

# 2. 更新 nuclei 模板
nuclei -update-templates

# 3. 一键安装 Go 后端（构建单二进制 + systemd 服务）
sudo bash deploy-go/install.sh
# 默认监听 127.0.0.1:15001；如需沿用旧端口，编辑 /etc/linksec-go.env 后重启服务。

# 4. 配置环境变量（可选）
sudo nano /etc/linksec-go.env      # LLM_PROVIDER / LLM_API_KEY / LINKSEC_PG_DSN ...

# 5. 构建并部署前端（web/）
cd web
npm ci
npm run build                       # 产物在 web/dist
sudo mkdir -p /var/www/linksec
sudo rsync -a --delete web/dist/ /var/www/linksec/
sudo cp ../docker/nginx-local.conf /etc/nginx/conf.d/linksec.conf
# 将 proxy_pass 指向实际后端端口（deploy-go 默认 15001；Docker 生产为 5000）
sudo nginx -s reload

# 6. 访问平台
# http://localhost
```

> 手工构建：`cd goserver && CGO_ENABLED=0 go build -o linksec-go ./cmd/linksec`，
> 然后以具备 NET_RAW/NET_ADMIN 能力的服务用户运行。

---

## 三、方式二：Docker 部署

### 前置要求
- Docker 20.x+
- Docker Compose 2.x+
- 运行 Docker 的宿主机需要 root/sudo

```bash
# 1. 复制环境变量
cp .env.example .env
# 可选：填入 LLM_API_KEY

# 2. 构建并启动（首次构建约 5-10 分钟，需拉取 Kali 镜像）
sudo docker compose up -d --build

# 3. 访问
# http://localhost
```

> **注意**：Docker 容器使用 `network_mode: host` 和 `NET_RAW` 能力，
> 确保 nmap SYN 扫描可以正常工作。

---

## 四、工具链说明

| 工具 | 作用 | 扫描阶段 |
|------|------|---------|
| `nmap` | 主机发现、端口扫描、服务识别、NSE 漏洞脚本 | discovery / port_scan / vuln_scan |
| `masscan` | 大规模高速端口扫描 | port_scan（激进模式） |
| `nikto` | Web 服务器漏洞扫描 | web_scan |
| `whatweb` | Web 应用指纹识别 | web_scan |
| `gobuster` | 目录 / 子域名枚举 | web_scan |
| `nuclei` | 基于模板的漏洞扫描（CVE / 配置问题） | vuln_scan |
| `enum4linux` | SMB / NetBIOS 服务枚举 | service_enum |
| `hydra` | 多协议弱口令爆破（SSH/FTP/RDP…） | brute_force（激进模式） |
| `smbclient` | SMB 连接测试 | service_enum |

平台启动时自动检测工具可用性，未安装的工具对应阶段会自动跳过。

---

## 五、扫描配置说明

| 配置 | 阶段 | 说明 |
|------|------|------|
| 🔍 快速侦察 | 主机发现 + 端口扫描 | 快速了解目标暴露面 |
| ⚔️ 全面渗透 | 全阶段（除爆破）| 推荐日常使用 |
| 💀 激进模式 | 全阶段含弱口令爆破 | 完整渗透测试 |
| 🕵️ 隐匿模式 | 低速慢扫，规避检测 | 对抗 IDS 场景 |
| 🌐 Web应用审计 | 专注 HTTP/HTTPS 服务 | Web 应用专项 |

---

## 六、AI 分析配置

| 模式 | 配置 | 说明 |
|------|------|------|
| 模拟模式（默认） | 无需配置 | 内置预设分析，无需联网 |
| 真实 AI 模式 | `LLM_PROVIDER` / `LLM_MODEL` / `LLM_API_KEY` / `LLM_BASE_URL` | 支持 Anthropic 与 OpenAI 兼容供应商（GLM / Z.ai / DeepSeek / Kimi / 通义千问 / OpenAI / 自定义 Base URL） |

---

## 七、API 接口

| 方法 | 路径 | 说明 |
|------|------|------|
| GET  | `/api/health` | 健康检查 + 工具可用性 |
| GET  | `/api/dashboard` | 面板统计（含工具状态） |
| GET  | `/api/scans` | 扫描任务列表 |
| POST | `/api/scans` | 创建扫描 `{target, profile}` |
| GET  | `/api/scans/:id` | 扫描详情 |
| POST | `/api/scans/:id/stop` | 停止扫描 |
| GET  | `/api/scans/:id/stream` | SSE 实时日志 |
| GET  | `/api/vulnerabilities` | 漏洞列表（支持 severity/scan_id 过滤） |
| POST | `/api/ai/analyze` | AI 分析 `{prompt, context}` |
| POST | `/api/ai/report/:id` | 生成渗透报告 |

---

## 八、v3.3 扩展功能（补齐）

> v3.3 在 v3.2.1 基础上补齐以下能力，当前实现位于 `goserver/internal/{httpapi,rbac,scanner,state}`。
> 未包含任何目标域名/网站拦截（如政府域名保护）功能。

### 8.1 功能总览

| 模块 | 说明 | 关键接口 |
|------|------|---------|
| 资产管理 | 域名/IP/端口/服务统一归档、自动去重、合并、CSV/JSON 导入导出、扫描覆盖跟踪、漏洞关联 | `/api/assets*` |
| 组件管理（v3.6） | 主机软件组件台账（Web服务器/中间件/框架/数据库/库/OS/设备）、扫描服务指纹自动提取、主机实例与漏洞关联 | `/api/components*` |
| 平台 RBAC | 多用户、角色（admin/operator/viewer）、登录令牌、按资源鉴权 | `/api/auth/*` `/api/users` `/api/roles` |
| 人机协同审批 | 高危操作（C2 指令/WebShell 执行/终端命令/技能执行/Payload 生成）审批模式，决策留痕、通过后自动执行 | `/api/approvals*` |
| 机器人接入 | 企业微信/钉钉/飞书/Slack/Telegram/QQ/通用 Webhook 通道管理、测试发送、群发 | `/api/bots/*` |
| SQLite/Postgres | 记录粒度写穿：请求结束 flush 脏记录，扫描日志独立追加；旧版 kv 快照可直读 | `/api/storage/info` |
| 漏洞状态流转 | detected→confirmed→exploited→remediated 状态机 | `POST /api/vulnerabilities/:id/status` |
| 攻击链增强 | 图谱数据（nodes/edges）、步骤追加与回放数据 | `/api/chains/:id/graph` `/api/chains/:id/steps` |
| AI 多智能体编排 | single / deep / plan-execute / supervisor 四种编排模式 | `POST /api/ai/orchestrate` |
| 报告导出 | 渗透报告 Markdown / HTML 文件下载 | `GET /api/ai/report/:id/export` |

### 8.2 登录与权限

- 首次启动自动创建默认管理员：`admin / admin123`，登录后请立即修改密码。
- 角色权限：`admin` 全部权限；`operator` 安全运营读写；`viewer` 只读。
- 所有 `/api/*` 接口（除 `/api/health` 与 `/api/auth/login`）默认要求登录
  （`Authorization: Bearer <token>` 或 SSE 用 `?token=`）。
- 如需关闭登录保护：`PUT /api/settings` 设置 `{"auth_enabled": false}`。

### 8.3 人机协同审批

- 默认关闭；开启：`PUT /api/settings` 设置 `{"approval_mode": true}`。
- 开启后，非 admin 角色执行高危操作会被拦截并生成审批单（202 返回 `approval_id`）。
- 审批人在「审批中心」批准后，`gov.Governor.ExecuteApproved` 在进程内直接调用领域
  执行器（不构造 HTTP 回放、不读取客户端请求头），结果回写审批单；拒绝则操作不执行。
  全部决策写入审计日志。

### 8.4 SQLite 持久化

- 路径由环境变量 `LINKSEC_DB` 指定（默认 `./data/linksec-go.db`）。
- 运行期按记录粒度写穿：handler 只改内存并标记脏记录，请求结束统一 flush；
  扫描日志是独立记录，追加一条只写一条。设置 `LINKSEC_PG_DSN` 可切换 Postgres。
- 旧版 `linksec.db` 的 `kv` 单元快照在启动时导入记录，正常退出时压回兼容快照，
  因此旧库可以直接启动并保留回读能力。
- Docker 部署已挂载 `linksec-data` 卷；请勿把数据库放在容器临时层。

---

## 八点五、v3.4 Token 用量统计（按单个任务 / 单次对话）

- 维度：**单个任务**（AI 分析任务、扫描任务 AI 阶段与报告、技能执行、攻击链分析）与**单次对话**（/api/ai/analyze 与 /api/ai/orchestrate 按 conversation_id 聚合），非全局汇总。
- 计数：模拟模式为启发式估算（CJK 字符 1:1、英文单词 ×1.3），真实 AI 模式使用 API 返回的精确 usage。
- 接口：`GET /api/ai/tokens?scope=conversation|task`（按单个对话/任务聚合列表）、`GET /api/ai/tokens/<id>`（单条明细）、`GET /api/ai/tokens/stats`（维度统计）。
- 前端：「AI 分析」页单次调用后展示本次输入/输出/合计 Token；「Token 用量」页按对话/任务双维度查看，点击行查看逐条明细。

---

## 九、迭代与版本标记约定

| 标记形式 | 含义 |
|----------|------|
| `vX.Y.Z` | 完整迭代：后端接口 / 功能 / 部署 / 文档变更 |
| `vX.Y.Z-UI<n>` | **纯 UI / 前端迭代**（特殊标记号）：仅界面与演示页，不改后端与部署 |

每次迭代记录见 [CHANGELOG.md](CHANGELOG.md)。交付文件名与页面内版本号同步携带标记号。

---

## 十、私有部署源（v3.3.1）

可在自有公网服务器搭建长期源码部署源，取代境外公共源下载依赖：

- 服务端：`deploy-server/gen_latest.py` 生成 `latest.json` 版本清单；`deploy-server/nginx-deploy.conf` 提供 8443 只读静态托管（仅放行清单/日志/部署包）
- 客户端：`deploy-server/update.sh --check|--force|--rollback` 实现版本比对、SHA256 校验、自动备份与失败回滚

详细步骤见 [deploy-server/README.md](deploy-server/README.md)。

---

## 十一、安全加固（v3.7）

- **传输安全**：生产环境请启用 HTTPS，示例配置见 `docker/nginx-tls.conf`（含安全响应头 CSP/X-Frame-Options/nosniff）；登录凭证勿在纯 HTTP 公网传输。
- **CORS**：默认关闭跨域（同源部署零配置）；开发时前端直连后端请设 `LINKSEC_CORS_ORIGINS=http://localhost:5500`。
- **SSRF 防护**：机器人 webhook 默认拒绝私网/回环/保留地址；自建内网机器人场景设 `LINKSEC_SSRF_ALLOW_PRIVATE=1`。
- **命令执行边界**：终端/WebShell 内置危险命令拦截（rm/mkfs/dd/分区/关机等）；仍建议仅在受控内网运行、审批模式开启、容器以最小权限运行。
- **依赖**：Go 单二进制（纯静态）；SQLite 驱动 `modernc.org/sqlite`、Postgres 驱动 `pgx`、MCP 客户端 `modelcontextprotocol/go-sdk`。
- 安全审计记录见 [CHANGELOG.md](CHANGELOG.md)。

---

## 十二、Ubuntu 测试版

测试版针对 Ubuntu 22.04/24.04 与桌面大字体显示优化，并使用独立端口，可与正式版同机共存：

| 版本 | 前端 | 后端 | 标识 |
|------|------|------|------|
| 正式版 | 80 | 5000（Docker）/ 15001（deploy-go） | `linksec-*` / `linksec-go.service` |
| 测试版 | **18080** | **127.0.0.1:15000** | `linksec-test-*` / `linksec-test.service` |

Docker 启动：

```bash
cp .env.test.example .env.test
sudo docker compose -f docker-compose.test.yml --env-file .env.test up -d --build
curl http://127.0.0.1:18080/api/health
```

Ubuntu 原生安装：

```bash
sudo bash deploy-ubuntu/install-test.sh
systemctl status linksec-test
```

访问：`http://<Ubuntu服务器IP>:18080`。详细说明见 [deploy-ubuntu/README.md](deploy-ubuntu/README.md)。

测试版 UI 字号：正文 15px、导航 13.5px、表格 12.5px、输入框 13.5px、页面标题 24px；小屏自动切换紧凑布局。

---

*LinkSec·AutoTest AI v4.5.2 — 仅供合法授权渗透测试使用*
