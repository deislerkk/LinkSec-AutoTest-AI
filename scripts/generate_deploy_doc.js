const fs = require('fs');
const {
  Document, Packer, Paragraph, TextRun, HeadingLevel, AlignmentType,
  Table, TableRow, TableCell, WidthType, BorderStyle, ShadingType,
  LevelFormat, PageBreak, Header, Footer, PageNumber,
  convertInchesToTwip, VerticalAlign, TabStopType, TabStopPosition
} = require('docx');

const FONT = "Microsoft YaHei";
const MONO = "Consolas";
const ACCENT = "1F4E79";   // 深蓝
const ACCENT2 = "2E75B6";  // 中蓝
const LIGHT = "DEEAF6";    // 浅蓝底
const CODEFILL = "F2F2F2";
const HEADFILL = "1F4E79";

// ---------- 基础 helpers ----------
function h1(text) {
  return new Paragraph({
    heading: HeadingLevel.HEADING_1,
    spacing: { before: 320, after: 160 },
    children: [new TextRun({ text, bold: true, color: ACCENT, size: 32, font: FONT })],
  });
}
function h2(text) {
  return new Paragraph({
    heading: HeadingLevel.HEADING_2,
    spacing: { before: 240, after: 120 },
    children: [new TextRun({ text, bold: true, color: ACCENT2, size: 26, font: FONT })],
  });
}
function h3(text) {
  return new Paragraph({
    heading: HeadingLevel.HEADING_3,
    spacing: { before: 160, after: 80 },
    children: [new TextRun({ text, bold: true, color: "333333", size: 22, font: FONT })],
  });
}
function p(text, opts = {}) {
  return new Paragraph({
    spacing: { after: 120, line: 300 },
    children: [new TextRun({ text, size: 21, font: FONT, ...opts })],
  });
}
function rich(runs, opts = {}) {
  return new Paragraph({
    spacing: { after: 120, line: 300 },
    children: runs.map(r => new TextRun({ size: 21, font: FONT, ...r })),
  });
}
function bullet(text) {
  return new Paragraph({
    numbering: { reference: "bullet-list", level: 0 },
    spacing: { after: 60, line: 280 },
    children: [new TextRun({ text, size: 21, font: FONT })],
  });
}
function step(n, text) {
  return new Paragraph({
    numbering: { reference: "step-list", level: 0 },
    spacing: { after: 60, line: 280 },
    children: [new TextRun({ text, size: 21, font: FONT })],
  });
}
function codeLine(text) {
  return new Paragraph({
    children: [new TextRun({ text: text || " ", font: MONO, size: 18 })],
    shading: { type: ShadingType.CLEAR, fill: CODEFILL },
    spacing: { after: 0, line: 240 },
    indent: { left: convertInchesToTwip(0.15) },
  });
}
function code(lines) {
  return lines.map(l => codeLine(l));
}
function note(text, label = "提示") {
  return new Paragraph({
    shading: { type: ShadingType.CLEAR, fill: LIGHT },
    spacing: { before: 80, after: 160, line: 280 },
    border: {
      left: { style: BorderStyle.SINGLE, size: 24, color: ACCENT2, space: 8 },
    },
    children: [
      new TextRun({ text: `${label}：`, bold: true, color: ACCENT, size: 21, font: FONT }),
      new TextRun({ text, size: 21, font: FONT }),
    ],
  });
}
function warn(text) {
  return note(text, "警告");
}
function pageBreak() {
  return new Paragraph({ children: [new PageBreak()] });
}

// ---------- 表格 helpers ----------
function cell(text, width, opts = {}) {
  return new TableCell({
    width: { size: width, type: WidthType.DXA },
    shading: opts.fill ? { type: ShadingType.CLEAR, fill: opts.fill } : undefined,
    verticalAlign: VerticalAlign.CENTER,
    margins: { top: 60, bottom: 60, left: 100, right: 100 },
    children: [new Paragraph({
      spacing: { after: 0, line: 240 },
      children: [new TextRun({ text: String(text), size: 19, font: opts.mono ? MONO : FONT, bold: opts.bold || false, color: opts.color })],
    })],
  });
}
function table(headers, rows, colWidths) {
  const total = colWidths.reduce((a, b) => a + b, 0);
  const headerRow = new TableRow({
    tableHeader: true,
    children: headers.map((h, i) => cell(h, colWidths[i], { bold: true, fill: HEADFILL, color: "FFFFFF" })),
  });
  const bodyRows = rows.map(r => new TableRow({
    children: r.map((c, i) => cell(c, colWidths[i], { mono: r._mono })),
  }));
  return new Table({
    width: { size: total, type: WidthType.DXA },
    columnWidths: colWidths,
    rows: [headerRow, ...bodyRows],
  });
}
function codeRow(label, cmd) {
  return new TableRow({
    children: [
      cell(label, 2200, { bold: true, fill: LIGHT }),
      cell(cmd, 6800, { mono: true }),
    ],
  });
}

// ---------- 文档构建 ----------
const children = [];

// ===== 封面 =====
children.push(new Paragraph({ spacing: { before: 2400 }, alignment: AlignmentType.CENTER, children: [new TextRun({ text: "LinkSec·AutoTest AI", bold: true, size: 60, color: ACCENT, font: FONT })] }));
children.push(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 200 }, children: [new TextRun({ text: "自动化渗透测试平台", size: 32, color: "595959", font: FONT })] }));
children.push(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 1200 }, children: [new TextRun({ text: "安装部署与运维手册", size: 40, bold: true, color: "333333", font: FONT })] }));
children.push(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 80 }, children: [new TextRun({ text: "版本：v4.5.1", size: 22, color: "595959", font: FONT })] }));
children.push(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 80 }, children: [new TextRun({ text: "部署环境：物理机 / 虚拟机（Kali Linux / Docker）", size: 22, color: "595959", font: FONT })] }));
children.push(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 80 }, children: [new TextRun({ text: "文档日期：2026-11-30", size: 22, color: "595959", font: FONT })] }));
children.push(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 1200 }, shading: { type: ShadingType.CLEAR, fill: LIGHT }, children: [new TextRun({ text: "本平台仅供已获授权的渗透测试使用。请确保已取得目标系统的书面授权，非法扫描可能违反法律法规。", size: 20, color: "C00000", bold: true, font: FONT })] }));
children.push(pageBreak());

// ===== 目录（手工） =====
children.push(new Paragraph({ heading: HeadingLevel.HEADING_1, spacing: { after: 160 }, children: [new TextRun({ text: "目录", bold: true, color: ACCENT, size: 32, font: FONT })] }));
const toc = [
  ["第一章", "产品概述"],
  ["第二章", "安装部署步骤"],
  ["第三章", "故障排查"],
  ["第四章", "运维维护"],
  ["第五章", "性能调优"],
  ["附录 A", "API 接口清单"],
  ["附录 B", "扫描配置与工具链说明"],
  ["附录 C", "v3.3 扩展功能说明"],
  ["附录 D", "私有部署源搭建（v3.3.1）"],
  ["附录 E", "v3.4 变更说明（去特征化与 Token 统计）"],
  ["附录 F", "v3.5 安全整改与 Agent 工具调用"],
  ["附录 G", "组件管理（v3.6）"],
  ["附录 H", "v3.7 安全加固（审计整改）"],
  ["附录 I", "Ubuntu 测试版（v3.8.0-beta.1）"],
  ["附录 J", "v3.9 多供应商与交付管线"],
  ["附录 K", "报告导出与工具巡检（v3.10）"],
  ["附录 L", "智能体与角色管理（v3.11）"],
  ["附录 M", "v3.12 知识库闭环修复"],
  ["附录 N", "v3.13 小改版（收敛/自动修复/编排/demo PDF）"],
  ["附录 O", "v3.14 源码审计与 HeroUI 升级"],
  ["附录 P", "v4.0 Go 后端（Go 化 + Postgres 里程碑）"],
  ["附录 Q", "外部 MCP 工具（v4.3.0）"],
];
for (const [no, title] of toc) {
  children.push(new Paragraph({ spacing: { after: 80 }, children: [new TextRun({ text: `${no}　${title}`, size: 22, font: FONT, color: "333333" })] }));
}
children.push(pageBreak());

// ===== 第一章 产品概述 =====
children.push(h1("第一章　产品概述"));
children.push(h2("1.1　产品简介"));
children.push(p("LinkSec·AutoTest AI 是一套自动化渗透测试平台，对接 Kali Linux 工具链（nmap、nuclei、nikto、hydra 等），提供主机发现、端口扫描、服务枚举、漏洞扫描、Web 应用审计、弱口令爆破、AI 攻击链分析与渗透报告生成等完整能力。平台内置中文单页 Web 前端，通过浏览器即可完成扫描任务创建、实时日志查看、漏洞浏览与报告导出。"));
children.push(p("平台在安全能力之外还提供项目、攻击链、C2 会话、WebShell 管理、知识库、技能包、任务管理、审计日志、机器人通知等辅助模块，面向授权红队与安全评估场景。"));
children.push(h2("1.2　系统架构"));
children.push(p("平台采用「前后端分离」架构："));
children.push(bullet("后端：Go 单二进制（goserver/，v4.0.0），核心为扫描引擎（os/exec 真实调用 Kali 工具链）、无状态签名 token 的 RBAC、AI 编排与报告导出；数据层支持 SQLite（与旧版 linksec.db 同构直读）与 Postgres（LINKSEC_PG_DSN 自动切换）双后端。"));
children.push(bullet("前端：全中文单页应用（public/index.html），由 Nginx 提供静态文件服务，并通过反向代理访问后端 API（与后端语言无关，v4.0 前端零改动）。"));
children.push(bullet("兼容基线：Python 版后端（backend/）保留用于对照与过渡，与 Go 版 API 契约一致、可同机并存。"));
children.push(p("端口约定：前端 80；Go 后端默认 127.0.0.1:15001（LINKSEC_GO_ADDR，测试版），替换 Python 版时将 Nginx 反代指向 15001 即可；Python 基线版后端为 5000/15000。进程以非 root 服务用户运行并授予 NET_RAW / NET_ADMIN 能力，保证 nmap SYN 扫描可用。"));
children.push(h2("1.3　部署方式总览"));
children.push(table(
  ["部署方式", "适用场景", "特点"],
  [
    ["Go 单二进制部署（v4.0.0 推荐）", "生产与验收环境", "sudo bash deploy-go/install.sh 一键安装；无 venv/gunicorn；SQLite/Postgres 双后端"],
    ["Kali/Ubuntu 手工部署", "已有工具链环境、需自定义", "手工构建二进制 + systemd/Nginx 装配"],
    ["Docker 容器化部署（Python 基线）", "兼容旧版与对照环境", "沿用 v3.x Docker 栈，作为过渡期对照基线"],
  ],
  [2800, 3200, 3000]
));
children.push(h2("1.4　版本与授权声明"));
children.push(p("当前版本：v4.5.1（后端·Go/Python，界面 v4.5.1），稳定版为 v3.7.0。本平台仅供合法授权渗透测试使用，使用前须取得目标系统的书面授权。禁止对未授权目标进行任何扫描、爆破或利用行为。"));

children.push(pageBreak());

// ===== 第二章 安装部署步骤 =====
children.push(h1("第二章　安装部署步骤"));
children.push(h2("2.1　部署前准备（软硬件要求）"));
children.push(h3("2.1.1　硬件最低要求"));
children.push(table(
  ["资源", "最低配置", "推荐配置"],
  [
    ["CPU", "2 核", "4 核及以上"],
    ["内存", "2 GB", "4 GB 及以上（激进模式需更大）"],
    ["磁盘", "10 GB", "20 GB 及以上（Kali 工具链 + nuclei 模板 + 字典）"],
    ["网络", "可访问目标内网", "同时具备外网（模板更新 / 镜像拉取）"],
  ],
  [1400, 3200, 4400]
));
children.push(h3("2.1.2　软件要求"));
children.push(table(
  ["方式", "软件要求"],
  [
    ["Go 单二进制部署", "任意 Linux（Kali/Ubuntu/Debian）；构建期需 Go 1.23+，运行期零依赖（纯静态二进制）"],
    ["Kali/Ubuntu 手工部署", "同上 + Nginx + systemd"],
    ["Docker 部署（Python 基线）", "Docker 20.x+、Docker Compose 2.x+（过渡期对照用）"],
  ],
  [2200, 6800]
));
children.push(warn("nmap SYN 扫描（-sS）必须以 root 或具备 CAP_NET_RAW/CAP_NET_ADMIN 能力的用户运行。Go 版 systemd 服务以非 root 用户 linksec-go 运行并授予上述能力（见 deploy-go/linksec-go.service）。"));

children.push(h2("2.2　方式一：Go 单二进制部署（v4.0.0 推荐）"));
children.push(h3("2.2.1　安装工具链与 Go 工具链"));
children.push(...code([
  "# Kali 通常已自带大部分工具，按需安装补充",
  "sudo apt update && sudo apt install -y nmap masscan nikto hydra enum4linux whatweb gobuster smbclient curl nuclei nginx golang-go",
]));
children.push(h3("2.2.2　更新 nuclei 模板"));
children.push(...code([
  "nuclei -update-templates",
]));
children.push(h3("2.2.3　一键安装 Go 后端（构建单二进制 + systemd 服务）"));
children.push(...code([
  "cd linksec",
  "sudo bash deploy-go/install.sh",
]));
children.push(note("脚本自动完成：创建服务用户 linksec-go → CGO_ENABLED=0 构建纯静态二进制 → 写入 /etc/linksec-go.env → 注册并启动 linksec-go.service（默认 127.0.0.1:15001）。"));
children.push(h3("2.2.4　配置环境变量（/etc/linksec-go.env）"));
children.push(...code([
  "# 生产：切换为 Postgres（存在 LINKSEC_PG_DSN 即自动启用）",
  "LINKSEC_PG_DSN=postgres://linksec:pass@127.0.0.1:5432/linksec",
  "# 或保持 SQLite（与旧版 linksec.db 同构，可直接互读）",
  "LINKSEC_DB=/var/lib/linksec-go/linksec-go.db",
  "# token 签名密钥（不设置则首次启动生成并持久化）",
  "LINKSEC_SECRET=change-me",
  "# LLM 供应商（LLM_PROVIDER/LLM_MODEL/LLM_API_KEY/LLM_BASE_URL/LLM_THINKING）",
  "sudo systemctl restart linksec-go",
]));
children.push(h3("2.2.5　部署前端（Nginx 反代）"));
children.push(...code([
  "sudo mkdir -p /var/www/linksec",
  "sudo cp frontend/public/index.html /var/www/linksec/",
  "sudo cp docker/nginx-local.conf /etc/nginx/conf.d/linksec.conf",
  "# 将 proxy_pass 指向 127.0.0.1:15001（Go 后端）",
  "sudo nginx -s reload",
]));
children.push(h3("2.2.6　访问平台"));
children.push(...code(["# 浏览器打开", "http://localhost"]));
children.push(note("替换 Python 版时：仅需将 Nginx proxy_pass 从 15000 改为 15001（或把 LINKSEC_GO_ADDR 改为 127.0.0.1:15000），前端与数据零改动。SQLite 模式下 Go 版可直接读取 Python 版 linksec.db。"));

children.push(h2("2.3　方式二：Docker 容器化部署（Python 基线，过渡期）"));
children.push(note("v4.0.0 起推荐使用 Go 单二进制部署（2.2）。本节 Docker 栈对应 Python 基线版，用于过渡期对照与回退；两版 API 契约一致、可并存。"));
children.push(h3("2.3.1　复制环境变量"));
children.push(...code([
  "cd linksec",
  "cp .env.example .env   # 可选：填入 ANTHROPIC_API_KEY",
]));
children.push(h3("2.3.2　构建并启动"));
children.push(...code([
  "sudo docker compose up -d --build",
]));
children.push(p("首次构建约需 5–10 分钟（需拉取 kalilinux/kali-rolling 镜像并安装工具链）。构建过程中会尝试从 GitHub 下载 nuclei 最新二进制并更新模板；若网络受限会自动跳过，不影响启动。"));
children.push(h3("2.3.3　常用容器命令"));
children.push(...code([
  "sudo docker compose logs -f backend   # 查看后端日志",
  "sudo docker compose ps               # 查看容器状态",
  "sudo docker compose down             # 停止并移除容器",
  "sudo docker compose restart backend  # 重启后端",
]));
children.push(h3("2.3.4　访问平台"));
children.push(...code(["# 浏览器打开", "http://localhost"]));

children.push(h2("2.4　环境变量说明（Go 后端）"));
children.push(table(
  ["变量", "必填", "默认值", "说明"],
  [
    ["LINKSEC_GO_ADDR", "否", "127.0.0.1:15001", "监听地址；替换 Python 版时改 127.0.0.1:15000"],
    ["LINKSEC_PG_DSN", "否", "（空）", "Postgres DSN；存在即启用 Postgres 后端，否则 SQLite"],
    ["LINKSEC_DB", "否", "./data/linksec-go.db", "SQLite 文件路径（与 Python 版 linksec.db 同构互读）"],
    ["LINKSEC_SECRET", "否", "自动生成并持久化", "token 签名密钥"],
    ["LLM_PROVIDER / LLM_MODEL / LLM_API_KEY / LLM_BASE_URL / LLM_THINKING", "否", "（空）", "LLM 供应商配置（与 Python 版 v3.9+ 一致；未配置时 mock 分析）"],
  ],
  [2800, 900, 2200, 3000]
));
children.push(note("AI 引擎默认运行在「模拟模式」，无需联网即可演示。真实 LLM 供应商接入（openai_compatible/anthropic 协议）在后续迭代补齐。"));
children.push(p("Python 基线版环境变量（过渡期）：ANTHROPIC_API_KEY、FLASK_ENV、LINKSEC_DB，见附录 A 附注。"));

children.push(h2("2.5　部署验证与验收清单"));
children.push(table(
  ["检查项", "验证方法", "预期结果"],
  [
    ["Go 后端健康检查", "curl http://127.0.0.1:15001/api/health", "返回 {status:online, version:4.0.0, platform:…(Go)}"],
    ["前端可访问", "浏览器打开 http://localhost", "出现中文登录/仪表盘页面"],
    ["API 反代正常", "浏览器打开 http://localhost/api/dashboard", "返回面板统计 JSON"],
    ["数据持久化", "重启 linksec-go 后重新登录", "用户/角色/扫描/设置/审计完整恢复"],
    ["AI 分析（模拟）", "发起一次 AI 分析请求", "返回 mock 分析结果"],
  ],
  [2200, 3400, 3400]
));

children.push(pageBreak());

// ===== 第三章 故障排查 =====
children.push(h1("第三章　故障排查"));
children.push(h2("3.1　常见问题速查表"));
children.push(table(
  ["症状", "可能原因", "解决方案"],
  [
    ["nmap SYN 扫描报错或无结果", "非特权运行 / 缺少 NET_RAW 能力", "确认 linksec-go.service 的 AmbientCapabilities 含 NET_RAW/NET_ADMIN"],
    ["页面能打开但 API 无响应", "Go 后端未启动 / 反代地址错误", "systemctl status linksec-go；核对 nginx proxy_pass 是否指向 15001"],
    ["80 端口被占用", "已有 Web 服务", "停止占用进程或修改 nginx listen 端口"],
    ["nuclei 模板找不到", "模板未更新 / 路径错误", "执行 nuclei -update-templates；检查 nuclei_templates 路径"],
    ["弱口令爆破无结果", "rockyou.txt 未解压 / 路径错误", "cd /usr/share/wordlists && gunzip rockyou.txt.gz"],
    ["AI 分析返回 mock", "未配置 LLM 供应商", "在 /etc/linksec-go.env 配置 LLM_PROVIDER/LLM_API_KEY 并重启"],
    ["重启后 token 失效/需重新登录", "LINKSEC_SECRET 变化", "固定 LINKSEC_SECRET 或保持默认（自动持久化到 DB）"],
    ["扫描超时中断", "timeout_seconds 默认 600s", "调大超时或改用快速侦察模式"],
    ["扫描状态为 failed", "工具缺失未实际执行", "进入「工具巡检」页修复缺失工具后重试（v3.12 门槛语义）"],
  ],
  [2500, 2900, 3600]
));

children.push(h2("3.2　日志定位方法"));
children.push(h3("3.2.1　Go 后端（systemd）"));
children.push(...code([
  "sudo journalctl -u linksec-go -f          # 实时日志",
  "sudo journalctl -u linksec-go -n 100      # 最近 100 行",
  "sudo systemctl status linksec-go          # 服务状态",
]));
children.push(h3("3.2.2　Nginx 日志"));
children.push(...code([
  "sudo tail -f /var/log/nginx/error.log",
  "sudo tail -f /var/log/nginx/access.log",
]));
children.push(h3("3.2.3　Python 基线版（过渡期）"));
children.push(...code([
  "sudo docker compose logs -f backend",
  "sudo docker compose logs -f frontend",
]));
children.push(h2("3.3　网络与权限问题排查"));
children.push(step(1, "确认端口监听：ss -lntp | grep -E ':(80|15001|15000)'（本机）或 docker ps。"));
children.push(step(2, "确认防火墙放行：sudo ufw status（若启用，放行 80）。"));
children.push(step(3, "确认能力授予：systemctl show linksec-go -p AmbientCapabilities（应含 NET_RAW NET_ADMIN）。"));
children.push(h2("3.4　健康检查与诊断命令"));
children.push(...code([
  "curl http://127.0.0.1:15001/api/health         # Go 后端健康（version 4.0.0）",
  "curl http://localhost/api/health              # 经 Nginx 反代",
  "ss -lntp | grep -E ':(80|15001)'              # 端口监听",
  "systemctl status nginx linksec-go             # 服务状态",
]));
children.push(note("后端 /api/health 会返回 version 与 platform（Go）；工具可用性见 /api/tools/status（13 工具巡检）。"));

children.push(pageBreak());

// ===== 第四章 运维维护 =====
children.push(h1("第四章　运维维护"));
children.push(h2("4.1　日常巡检"));
children.push(bullet("每日：确认后端 /api/health 返回 online（version 4.0.0），systemctl status linksec-go 正常。"));
children.push(bullet("每周：查看扫描任务列表与审计日志，清理过期任务。"));
children.push(bullet("每月：执行 nuclei -update-templates 更新漏洞模板；apt update 更新工具链。"));
children.push(h2("4.2　升级与更新"));
children.push(h3("4.2.1　更新漏洞模板与工具链"));
children.push(...code([
  "sudo apt update && sudo apt upgrade -y",
  "nuclei -update-templates",
]));
children.push(h3("4.2.2　升级平台代码（Go 后端）"));
children.push(...code([
  "# 拉取新版本代码后重新执行安装脚本（单二进制替换，秒级完成）",
  "sudo bash deploy-go/install.sh",
  "",
  "# 或手工构建替换：",
  "cd goserver && CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o /opt/linksec-go/linksec-go ./cmd/linksec",
  "sudo systemctl restart linksec-go",
]));
children.push(note("Go 版升级即替换单二进制并重启服务；数据在 SQLite/Postgres 中，不随升级丢失。"));
children.push(h2("4.3　备份与恢复"));
children.push(p("v4.0.0 起数据全部持久化（SQLite 文件或 Postgres），不再依赖进程内存："));
children.push(bullet("SQLite 模式：备份 /var/lib/linksec-go/linksec-go.db（含 WAL 文件）；恢复时停服替换文件后重启。"));
children.push(bullet("Postgres 模式：pg_dump linksec > backup.sql；恢复用 psql 导入。"));
children.push(bullet("定期导出渗透报告（报告四格式导出）作为扫描结果的离线留存。"));
children.push(bullet("对 /etc/linksec-go.env 中的密钥等敏感配置做备份与访问控制（文件权限 600）。"));
children.push(h2("4.4　安全加固建议"));
children.push(bullet("平台内置 RBAC 登录保护（admin/operator/viewer + 自定义角色），务必修改默认口令并仅在内网或受控环境部署。"));
children.push(bullet("在 Nginx 上增加访问控制（IP 白名单、HTTP Basic Auth）与 HTTPS（TLS）。"));
children.push(bullet("C2 会话、WebShell、终端等高危模块默认收敛关闭（v3.10/v3.13），确需使用时由管理员在系统设置显式开启。"));
children.push(bullet("审计日志定期归档，便于追踪操作行为；Webhook 通道内置 SSRF 防护。"));
children.push(h2("4.5　启停与进程管理（Go 后端 systemd）"));
children.push(p("deploy-go/install.sh 已自动生成 /etc/systemd/system/linksec-go.service（非 root 用户 + NET_RAW/NET_ADMIN 能力 + 自动重启）。常用命令："));
children.push(...code([
  "sudo systemctl status linksec-go      # 状态",
  "sudo systemctl restart linksec-go     # 重启",
  "sudo systemctl stop linksec-go        # 停止",
  "sudo journalctl -u linksec-go -n 50   # 最近日志",
]));
children.push(p("Python 基线版（过渡期）沿用 Docker 栈：sudo docker compose restart backend。"));

children.push(pageBreak());

// ===== 第五章 性能调优 =====
children.push(h1("第五章　性能调优"));
children.push(h2("5.1　后端（Go）调优"));
children.push(bullet("Go 单进程天然多核并发（goroutine），无需 worker 数配置；可通过 GOMAXPROCS 控制并行度（默认=核数，通常无需调整）。"));
children.push(bullet("并发扫描上限由 /api/settings 的 max_concurrent_scans 控制（默认 3），大内存机器可上调。"));
children.push(bullet("扫描阶段超时由 timeout_seconds 控制（默认 600s），大网段/全端口可调 900–1200。"));
children.push(bullet("生产数据层建议切换 Postgres（LINKSEC_PG_DSN）：多实例共享、关联查询能力与备份体系均优于 SQLite 单文件。"));
children.push(h2("5.2　扫描引擎调优"));
children.push(p("扫描引擎参数通过 PUT /api/settings 动态调整（Go/Python 版语义一致）："));
children.push(table(
  ["参数", "默认值", "调优建议"],
  [
    ["max_concurrent_scans", "3", "并发扫描上限；内存充足可上调，注意工具并发压力"],
    ["timeout_seconds", "600", "大网段/全端口扫描建议 900–1200"],
    ["hydra_threads", "16", "弱口令爆破线程数；过高易触发目标防护"],
    ["nmap_flags（按扫描配置）", "-T4 -p- --min-rate 5000", "激进模式 -T5 --min-rate 10000 速度更快但更易被检测"],
  ],
  [3000, 2600, 3400]
));
children.push(note("扫描速度与隐蔽性成反比。隐匿模式（-T2 --top-ports 500）用于规避 IDS，全面/激进模式用于完整评估，请按授权范围与目标承受能力选择。"));
children.push(h2("5.3　Nginx 调优"));
children.push(bullet("反代已关闭 proxy_buffering 并开启 chunked_transfer_encoding，保证 SSE 实时日志推送不断流，请勿回退。"));
children.push(bullet("proxy_read_timeout 与后端 timeout 保持一致，避免长扫描时连接被断开。"));
children.push(bullet("根据并发调整 nginx worker_processes 与 worker_connections。"));
children.push(h2("5.4　系统级调优"));
children.push(bullet("提高文件描述符上限：ulimit -n 65535（扫描会打开大量套接字）。"));
children.push(bullet("确保 /usr/share/wordlists 字典完整可用（rockyou.txt 需解压）。"));
children.push(bullet("nuclei 模板保持最新，可显著提升漏洞检出率。"));
children.push(bullet("PDF 报告中文渲染依赖系统 CJK 字体，建议安装 fonts-noto-cjk。"));
children.push(h2("5.5　AI 引擎调优"));
children.push(bullet("默认模拟模式零开销、无需联网；配置 LLM_PROVIDER/LLM_API_KEY 启用真实分析（真实供应商协议接入在后续迭代补齐）。"));
children.push(bullet("推理模型场景使用 LLM_THINKING=disabled 关闭深度思考，避免思考 token 挤占输出预算（KB-03 修复）。"));
children.push(bullet("确保 LLM API 配额充足，避免高并发下触发限流；Token 台账可观察用量。"));

children.push(pageBreak());

// ===== 附录 A：API 接口清单 =====
children.push(h1("附录 A　API 接口清单"));
children.push(p("后端基础地址：Go 版 http://<host>:15001（LINKSEC_GO_ADDR），经 Nginx 反代为 http://<host>/api/...；Python 基线版为 5000/15000。两版 API 契约一致。"));
children.push(table(
  ["方法", "路径", "说明"],
  [
    ["GET", "/api/health", "健康检查 + 工具可用性"],
    ["GET", "/api/dashboard", "面板统计（含工具状态）"],
    ["GET", "/api/scans", "扫描任务列表"],
    ["POST", "/api/scans", "创建扫描 {target, profile}"],
    ["GET", "/api/scans/:id", "扫描详情"],
    ["POST", "/api/scans/:id/stop", "停止扫描"],
    ["GET", "/api/scans/:id/stream", "SSE 实时日志"],
    ["GET", "/api/vulnerabilities", "漏洞列表（severity/scan_id 过滤，分页）"],
    ["POST", "/api/ai/analyze", "AI 分析 {prompt, context}"],
    ["POST", "/api/ai/report/:id", "生成渗透报告"],
    ["GET/POST", "/api/projects", "项目列表 / 创建"],
    ["GET/POST", "/api/chains", "攻击链列表 / 创建"],
    ["GET/POST", "/api/c2/sessions", "C2 会话列表 / 注册"],
    ["GET/POST", "/api/webshells", "WebShell 管理"],
    ["POST", "/api/terminal/exec", "终端命令执行"],
    ["GET/POST", "/api/knowledge", "知识库管理"],
    ["GET/POST", "/api/skills", "技能包管理"],
    ["GET/POST", "/api/tasks", "任务管理"],
    ["GET", "/api/notifications", "通知列表"],
    ["GET", "/api/audit", "审计日志"],
    ["GET/PUT", "/api/settings", "系统设置读写"],
  ],
  [1600, 3400, 4000]
));

children.push(pageBreak());

// ===== 附录 B：扫描配置与工具链 =====
children.push(h1("附录 B　扫描配置与工具链说明"));
children.push(h2("B.1　扫描配置（profile）"));
children.push(table(
  ["配置", "执行阶段", "nmap 参数"],
  [
    ["快速侦察", "主机发现 + 端口扫描", "-T4 --top-ports 1000"],
    ["全面渗透（默认）", "全阶段（除爆破）", "-T4 -p- --min-rate 5000"],
    ["激进模式", "全阶段含弱口令爆破", "-T5 -p- --min-rate 10000"],
    ["隐匿模式", "低速慢扫（规避检测）", "-T2 -sS --top-ports 500"],
    ["Web 应用审计", "专注 HTTP/HTTPS 服务", "-T4 -p 80,443,8080,8443,8888,3000,5000,9090"],
  ],
  [2400, 3400, 3200]
));
children.push(h2("B.2　工具链与扫描阶段对照"));
children.push(table(
  ["工具", "作用", "扫描阶段"],
  [
    ["nmap", "主机发现、端口扫描、服务识别、NSE 漏洞脚本", "discovery / port_scan / vuln_scan"],
    ["masscan", "大规模高速端口扫描", "port_scan（激进模式）"],
    ["nikto", "Web 服务器漏洞扫描", "web_scan"],
    ["whatweb", "Web 应用指纹识别", "web_scan"],
    ["gobuster", "目录 / 子域名枚举", "web_scan"],
    ["nuclei", "基于模板的漏洞扫描（CVE / 配置问题）", "vuln_scan"],
    ["enum4linux", "SMB / NetBIOS 服务枚举", "service_enum"],
    ["hydra", "多协议弱口令爆破（SSH/FTP/RDP…）", "brute_force（激进模式）"],
    ["smbclient", "SMB 连接测试", "service_enum"],
  ],
  [1900, 4100, 3000]
));
children.push(note("平台启动时自动检测工具可用性，未安装的工具对应阶段会自动跳过，不影响其余阶段正常运行。"));

children.push(pageBreak());

// ===== 附录 C：v3.3 扩展功能 =====
children.push(h1("附录 C　v3.3 扩展功能说明"));
children.push(p("v3.3 在 v3.2.1 基础上补齐以下能力（代码位于 backend/ext_v3.py 及新增模块 storage/rbac/assets/approvals/bots.py）。未包含任何目标域名/网站拦截（如政府域名保护）功能。"));
children.push(h2("C.1　新增功能总览"));
children.push(table(
  ["模块", "说明", "关键接口"],
  [
    ["资产管理", "域名/IP/端口/服务归档、自动去重、合并、CSV/JSON 导入导出、扫描覆盖跟踪、漏洞关联", "/api/assets*"],
    ["平台 RBAC", "多用户、角色（admin/operator/viewer）、登录令牌、按资源鉴权", "/api/auth/*、/api/users、/api/roles"],
    ["人机协同审批", "高危操作（C2 指令/WebShell 执行/终端命令/技能执行/Payload 生成）审批模式，决策留痕、批准后自动回放执行", "/api/approvals*"],
    ["机器人接入", "企业微信/钉钉/飞书/Slack/Telegram/QQ/通用 Webhook 通道管理、测试与群发", "/api/bots/*"],
    ["SQLite 持久化", "全量存储每 10 秒快照落盘，重启自动恢复", "/api/storage/info"],
    ["漏洞状态流转", "detected→confirmed→exploited→remediated 状态机", "POST /api/vulnerabilities/:id/status"],
    ["攻击链增强", "图谱数据（nodes/edges）、步骤追加与回放", "/api/chains/:id/graph、/api/chains/:id/steps"],
    ["AI 多智能体编排", "single / deep / plan-execute / supervisor 四种模式", "POST /api/ai/orchestrate"],
    ["报告导出", "渗透报告 Markdown / HTML 文件下载", "GET /api/ai/report/:id/export"],
  ],
  [2200, 4200, 2600]
));
children.push(h2("C.2　登录与权限"));
children.push(bullet("首次启动自动创建默认管理员 admin / admin123，登录后请立即修改密码（PUT /api/auth/password）。"));
children.push(bullet("角色权限：admin 全部权限；operator 安全运营读写；viewer 只读（仅 GET）。"));
children.push(bullet("除 /api/health 与 /api/auth/login 外，所有接口默认要求登录：请求头 Authorization: Bearer <token>，SSE 使用 ?token= 查询参数。"));
children.push(bullet("如需关闭登录保护：PUT /api/settings 设置 {\"auth_enabled\": false}。"));
children.push(h2("C.3　人机协同审批"));
children.push(bullet("默认关闭；开启：PUT /api/settings 设置 {\"approval_mode\": true}。"));
children.push(bullet("开启后，非 admin 角色执行高危操作返回 202 与 approval_id，操作挂起；admin 免审批直接执行。"));
children.push(bullet("审批人批准后系统以审批人身份自动回放执行原请求，结果回写审批单；拒绝则操作不执行。全部决策写入审计日志。"));
children.push(h2("C.4　SQLite 持久化"));
children.push(bullet("路径由环境变量 LINKSEC_DB 指定，默认 backend/data/linksec.db。"));
children.push(bullet("所有内存存储（扫描/漏洞/项目/攻击链/C2/WebShell/知识库/技能/任务/审计/通知/资产/用户/角色/审批单/机器人通道）每 10 秒自动快照，进程退出时兜底保存。"));
children.push(bullet("Docker 部署建议为 backend 容器挂载持久卷保存 data/ 目录（docker-compose 中为 linksec-tmp 之外新增卷或目录映射）。"));
children.push(note("新模块均在无 Kali 工具的环境可完整运行（审批、资产、RBAC、机器人、编排均为平台能力），不影响原扫描引擎的优雅降级逻辑。"));
children.push(h2("C.5　迭代与版本标记约定"));
children.push(p("每次迭代必须携带版本标记；纯 UI / 前端界面迭代使用特殊标记号区分，规则如下："));
children.push(table(
  ["标记形式", "含义", "示例"],
  [
    ["vX.Y.Z", "完整迭代：后端接口 / 功能逻辑 / 部署方式 / 文档变更", "v3.3.0"],
    ["vX.Y.Z-UI<n>", "纯 UI / 前端迭代（特殊标记号）：仅界面、演示页、样式调整，不改变后端接口与部署方式", "v3.3.0-UI1、v3.3.0-UI2"],
  ],
  [2400, 4600, 2000]
));
children.push(bullet("每次迭代在包内 CHANGELOG.md 追加一条记录（日期、标记号、变更范围、变更摘要）。"));
children.push(bullet("交付文件名同步携带标记号，例如 产品_v3.3.0-UI1_功能演示demo.html；页面内 logo/平台信息处同步显示标记号。"));
children.push(bullet("本手册（文档类）随完整版本号更新，纯 UI 迭代不占用主版本号。"));
children.push(table(
  ["迭代记录", "标记号", "范围", "摘要"],
  [
    ["2026-12-08", "v4.5.1", "后端+文档", "发布自查与推送：交付前自测全绿（vet/全量测试/前端语法/后端冒烟/伪造头拒绝路径）；版本标记推进；CHANGELOG 补记"],
    ["2026-12-07", "v4.5.0", "后端+文档", "治理门控重做（审批绕过漏洞闭环/回放去 HTTP/危险命令合并 22 类）；agent 真循环（LLM 双适配器+工具回流+max_iters 生效）；工具目录统一调用器（内部工具可调用）；扫描引擎接缝（-race 通过）；脏单元写穿；方法论文档 16 智能体+角色；事实 9 类；pentest 利用评估真实执行；漏洞状态机 400"],
    ["2026-12-07", "v4.4.1", "后端+前端+demo+文档", "Kali 虚拟机实测闭环 6 项缺陷：扫描阶段终态回写/任务阶段聚合/攻击链节点数/报告主机数/扫描 ID 重启碰撞/URL 目标归一化；部署+全链路验证（任务书→八阶段→真实工具→攻击链→报告）"],
    ["2026-12-07", "v4.4.0", "后端+前端+demo+文档", "自动化渗透全链路任务：自然语言任务书→目标校验→八阶段管线（侦察/攻击面/验证/利用评估/AI 分析/攻击链/事实/报告）→真实执行与证据留痕→报告交付；AI 计划增强；任务页全链路详情；demo 同步"],
    ["2026-12-07", "v4.3.1", "后端+前端+文档", "缺陷修复：扫描类任务真实执行并回写结果；工具自动修复 root 环境真实安装；LLM 配置（供应商预设/默认模型/页面保存）全链路生效 + 设置页草稿保留防自动刷新清空；改密链路（PUT 路由/响应形状/新令牌续期）；SSE done 事件收尾防重连"],
    ["2026-12-01", "v4.3.0", "后端+部署+文档", "MCP 客户端能力：mcp.json 双传输（stdio/streamable HTTP）；确定性门控（enabled/allowlist/32KB 参数/会话预算/超时/50KB 截断落盘）；GET /api/tools 合并清单 + POST /api/tools/call 统一执行；agent 动态接入外部工具并记录证据链；最小可复现示例 scripts/mcp_demo/"],
    ["2026-11-30", "v4.2.0", "后端+前端+文档", "安全审计 F1-F10 闭环；攻击链自动构建（真实证据 DAG + 防幻觉门控）；Go 真实 LLM 编排；agent 边渗透边记录（事实黑板/已验证漏洞）"],
    ["2026-11-30", "v4.0.0", "后端+部署+文档", "Go 化 + Postgres 合并里程碑：goserver/ 114 路由契约对齐（前端零改动）、SQLite/Postgres 双后端、单二进制部署、四格式报告导出"],
    ["2026-11-30", "v3.14.0-UI1", "纯 UI", "HeroUI 流行设计语言升级（#006FEE 主色/Inter 字体/12px 圆角/柔和阴影/焦点环），附 Claude Desktop 接 HeroUI MCP 指南"],
    ["2026-11-30", "v3.14.0", "后端+前端+demo", "自然语言源码审计（移植 ocr-agent 编排模式：NL→计划→异步审计→可视化；ocr CLI 真实引擎 + 演示引擎降级）"],
    ["2026-11-30", "v3.13.0", "后端+前端+demo", "终端收敛+路由守卫（C2/WS/终端 403）；工具巡检自动修复全部；智能体单跑/编排中心/执行记录；demo PDF 真实生成"],
    ["2026-11-30", "v3.12.0", "后端+前端+部署", "知识库闭环：无状态签名 token（KB-01）；推理模型 thinking 兼容（KB-03）；tools_used 真实化+扫描完成门槛（KB-09/10）；service 文案版本注入（KB-04）；配置阶段说明（KB-08）"],
    ["2026-11-30", "v3.11.0", "后端+前端+文档", "智能体管理（一级导航，侦察/分析/利用/报告+自定义，报告智能体五段式规范）；自定义角色+18 项权限目录 CRUD；编排联动名册"],
    ["2026-11-30", "v3.10.0", "后端+前端+工具链", "报告预览/下载（Markdown/HTML/Word/PDF）；C2/WebShell 收敛隐藏；渗透工具自动巡检（一级目录）"],
    ["2026-11-30", "v3.9.0", "后端+前端+工具链", "LLM 多供应商（GLM/DeepSeek/Kimi/千问/OpenAI/Claude）；settings 持久化+interrupted 标记；make release 管线；Postgres 迁移设计"],
    ["2026-11-23", "v3.8.0-beta.1", "前端+Ubuntu部署", "测试版大字体 UI；Ubuntu Docker/systemd 双部署；18080/15000 与稳定版 80/5000 同机共存"],
    ["2026-11-20", "v3.7.0", "后端+前端+部署", "安全加固：XSS 转义/SSRF 防护/命令拦截/CORS 收紧/改密吊销/依赖升级/TLS 示例"],
    ["2026-11-16", "v3.6.0", "后端+前端+文档", "组件管理：资产→组件→漏洞中间层，扫描服务指纹自动提取、主机实例与漏洞关联"],
    ["2026-11-13", "v3.5.0", "后端+前端+文档", "安全整改（审批重放/职责分离/scrypt/密钥掩码/强制改密/异常收敛）+ Agent 工具调用循环"],
    ["2026-11-13", "v3.4.0", "后端+前端+文档", "去特征化（源码零外部参考特征）+ Token 用量统计（单个任务/单次对话维度）"],
    ["2026-11-13", "v3.3.1", "部署交付", "私有部署源三件套（latest.json 生成 / Nginx 只读托管 / 客户端更新回滚脚本），实测通过"],
    ["2026-11-13", "v3.3.0", "后端+前端+文档", "补齐 9 项功能（资产管理/RBAC/审批/机器人/持久化/漏洞流转/攻击链图谱/AI 编排/报告导出）"],
    ["2026-11-13", "v3.3.0-UI1", "纯 UI", "v3.3 全功能演示 HTML（登录/资产/审批/机器人/用户角色/编排/图谱回放）"],
  ],
  [1700, 1800, 2000, 3500]
));

children.push(pageBreak());

// ===== 附录 D：私有部署源搭建（v3.3.1） =====
children.push(h1("附录 D　私有部署源搭建（v3.3.1）"));
children.push(p("v3.3.1 提供私有部署源三件套（位于部署包 deploy-server/ 目录），可在自有公网服务器（如 134.175.131.134）搭建长期源码部署源，取代 GitHub 等外部下载依赖，实现一键更新。"));
children.push(h2("D.1　服务端搭建（一次性，约 5 分钟）"));
children.push(...code([
  "# 1. 创建部署包目录并放入部署包 + 变更日志",
  "sudo mkdir -p /srv/linksec-deploy",
  "sudo cp LinkSec_AutoTest_AI_v3.3.1.zip CHANGELOG.md /srv/linksec-deploy/",
  "",
  "# 2. 生成版本清单 latest.json（含 SHA256）",
  "sudo python3 gen_latest.py --dir /srv/linksec-deploy \\",
  "    --version v3.3.1 --file LinkSec_AutoTest_AI_v3.3.1.zip \\",
  "    --base-url https://134.175.131.134:8443 --note \"私有部署源上线\"",
  "",
  "# 3. 部署 Nginx 只读托管（8443 独立端口）",
  "sudo cp nginx-deploy.conf /etc/nginx/conf.d/linksec-deploy.conf",
  "sudo nginx -t && sudo nginx -s reload",
  "",
  "# 4. 验证",
  "curl -sk https://134.175.131.134:8443/latest.json",
]));
children.push(note("每次发布新版本：上传新 zip + 更新 CHANGELOG.md → 重新运行 gen_latest.py 覆盖 latest.json 即可，无需重启 Nginx。"));
children.push(h2("D.2　客户端更新"));
children.push(...code([
  "./update.sh --check     # 检查新版本",
  "./update.sh             # 更新（自动备份、SHA256 校验、失败自动回滚）",
  "./update.sh --force     # 强制重装当前版本",
  "./update.sh --rollback  # 回滚到上一次备份",
]));
children.push(p("环境变量可覆盖：LINKSEC_UPDATE_URL（部署源地址，默认 https://134.175.131.134:8443）、LINKSEC_INSTALL_DIR（安装目录）。更新完成后按原部署方式重启（Go 版：sudo systemctl restart linksec-go；Python 基线：docker compose up -d --build 或重启 gunicorn/systemd）。"));
children.push(h2("D.3　安全要点"));
children.push(bullet("部署源与业务应用分离（独立端口/目录），互不影响。"));
children.push(bullet("Nginx 仅开放 GET、禁止目录浏览、仅放行 latest.json / CHANGELOG.md / LinkSec_AutoTest_AI_*.zip 三类文件，其余路径一律拒绝；访问日志单独归档。"));
children.push(bullet("证书有效期监控（默认配置证书路径需按实际调整）；云服务器安全组仅放行 8443 与业务端口。"));
children.push(bullet("客户端 SHA256 校验可防篡改；实测场景：清单被篡改 → 更新拒绝；解压失败 → 自动回滚。"));
children.push(h2("D.4　实测记录（2026-11-13）"));
children.push(table(
  ["测试项", "结果"],
  [
    ["--check 版本检查（未安装/已最新）", "通过"],
    ["完整更新（下载 → SHA256 校验 → 解压 → 版本号写入）", "通过"],
    ["清单 SHA256 被篡改", "更新被拒绝（校验失败）"],
    ["--force 强制重装 + 旧版本备份", "通过"],
    ["--rollback 回滚恢复旧目录", "通过"],
  ],
  [4400, 4600]
));

children.push(pageBreak());

// ===== 附录 E：v3.4 变更说明（去特征化与 Token 统计） =====
children.push(h1("附录 E　v3.4 变更说明"));
children.push(h2("E.1　去特征化（源码清理）"));
children.push(bullet("清除源码中全部外部参考特征：模块注释、路径名、流程名、图标与外部下载链接等，全库检索零残留。"));
children.push(bullet("backend/Dockerfile 的 nuclei 安装改为 Kali 官方源（apt install nuclei），移除全部外部下载调用，构建不再依赖境外接口。"));
children.push(bullet("部署源与客户端脚本同步清理外部品牌表述。"));
children.push(h2("E.2　Token 用量统计（v3.4 新功能）"));
children.push(p("按「单个任务」与「单次对话」维度记录输入/输出/总 Token 数（非全局汇总）。新增 backend/token_usage.py 台账模块。"));
children.push(table(
  ["范围", "记录时机"],
  [
    ["对话（conversation）", "POST /api/ai/analyze、POST /api/ai/orchestrate，按 conversation_id 自动聚合"],
    ["任务（task）", "AI 分析类任务（POST /api/tasks type=ai_analysis）、扫描任务 AI 攻击链分析与报告阶段、技能包执行、攻击链 AI 分析、报告生成与导出"],
  ],
  [2600, 6400]
));
children.push(bullet("计数方式：模拟模式为启发式估算（CJK 字符 1:1、英文单词 ×1.3、其余 ×0.5，usage.estimated=true）；真实 AI 模式使用 API 返回的精确 usage。"));
children.push(bullet("新接口：GET /api/ai/tokens?scope=conversation|task（按单个对话/任务聚合）、GET /api/ai/tokens/<id>（单条明细）、GET /api/ai/tokens/stats（维度统计）。"));
children.push(bullet("前端：「AI 分析」页单次调用展示本次输入/输出/合计 Token；新增「Token 用量」页面（对话/任务双维度 Tab + 点击行查看逐条明细）。"));
children.push(bullet("Token 记录随 SQLite 持久化（token_records 存储单元），重启不丢失。"));
children.push(h2("E.3　实测记录（2026-11-13）"));
children.push(table(
  ["测试项", "结果"],
  [
    ["同一对话多次请求自动聚合（消息数/合计累加）", "通过"],
    ["编排 4 种模式均返回 usage（含调用次数）", "通过"],
    ["扫描任务 AI 阶段 + 报告生成/导出计入同一任务", "通过（4 条明细累计 955 tokens）"],
    ["AI 分析类任务计入任务维度", "通过"],
    ["Token 记录持久化（重启后恢复）", "通过"],
    ["全库外部特征检索", "零残留"],
  ],
  [4400, 4600]
));

children.push(pageBreak());

// ===== 附录 F：v3.5 安全整改与 Agent 工具调用 =====
children.push(h1("附录 F　v3.5 安全整改与 Agent 工具调用"));
children.push(h2("F.1　P0 安全整改（对照外部评审）"));
children.push(table(
  ["整改项", "修复内容"],
  [
    ["审批重放窗口", "回放凭证改为一次性随机 exec_key（仅服务端内存持有），状态机 approved→executing→executed，执行后凭证即焚；伪造旧式凭证实测无效"],
    ["审批职责分离", "审批人不能审批自己提交的申请（403）"],
    ["admin 免审批", "改为可配置 approval_admin_bypass，默认关闭——开启审批模式后 admin 同样受审"],
    ["密码哈希", "SHA-256+8 字节盐 → scrypt（N=2^14, r=8, p=1）+16 字节盐；旧格式哈希登录成功后自动升级"],
    ["默认口令", "首次登录强制修改密码（must_change_password 标记 + 前端弹窗）"],
    ["密钥回显", "机器人通道 webhook/token 对外掩码（https:******7890），明文仅存库；用户接口不回显 pwd/salt"],
    ["异常信息", "终端/WebShell/通知异常细节收敛为通用提示，服务端留痕"],
  ],
  [2600, 6400]
));
children.push(h2("F.2　Agent 工具调用循环（P1）"));
children.push(bullet("新增 POST /api/ai/agent：Claude function calling（tools 协议）驱动平台真实工具：nmap_scan（真实扫描引擎）、list_assets、get_scan、create_report，循环至模型给出结论或达到迭代上限（默认 8，上限 20）。"));
children.push(bullet("模拟模式（无 API Key）内置决策序列，仍真实调用扫描引擎，离线可演示。"));
children.push(bullet("前端「AI 分析」页新增 Agent 面板：工具调用轨迹（终端风格）+ 分析结论 + Token 用量。"));
children.push(bullet("「多智能体编排」措辞修正为「多模式 AI 编排」（single/deep/plan-execute/supervisor 为多轮 prompt 编排，与 Agent 工具调用分列，表述与实际一致）。"));
children.push(h2("F.3　实测记录（2026-11-13）"));
children.push(table(
  ["测试项", "结果"],
  [
    ["默认口令强制改密（登录标记→改密→清除）", "通过"],
    ["scrypt 存储 + 接口不回显 pwd/salt", "通过"],
    ["webhook 密钥掩码（创建/列表）", "通过"],
    ["admin 高危操作需审批（bypass 默认关）", "202 待审批"],
    ["自我审批 → 403 职责分离", "通过"],
    ["operator 申请 → admin 批准 → 回放执行（exec_key 即焚）", "通过"],
    ["伪造旧式回放头 → 无效", "通过"],
    ["Agent：2 次真实工具调用（list_assets + nmap_scan），扫描落库，Token 计入对话", "通过"],
  ],
  [4400, 4600]
));
children.push(note("政府域名拦截（tool_guard）经项目方决策维持不实现，风险自担；如需恢复另行立项。详细整改记录见仓库 docs/security-remediation.md。"));

children.push(pageBreak());

// ===== 附录 G：组件管理（v3.6.0） =====
children.push(h1("附录 G　组件管理（v3.6.0）"));
children.push(p("v3.6 补全「资产 → 组件 → 漏洞/CVE」关键中间层：资产是域名/IP，组件是运行其上的软件（Web 服务器/中间件/框架/数据库/组件库/操作系统/网络设备），漏洞落在具体组件版本上。"));
children.push(h2("G.1　核心能力"));
children.push(bullet("组件台账：名称+版本自动去重；支持类型/关键词检索与统计（总数、主机覆盖、关联漏洞数、类型分布）。"));
children.push(bullet("扫描自动提取：扫描完成后自动解析服务指纹（nmap service/product/version），按常见服务名自动分类组件并关联主机实例（含端口与服务）；也可手动触发 POST /api/components/extract 或手动录入。"));
children.push(bullet("漏洞关联：组件 ↔ 漏洞/CVE 关联（如 Log4j 2.14.1 → CVE-2021-44228），支撑版本化漏洞排查——某组件出现新 CVE 时快速定位全网受影响主机。"));
children.push(bullet("数据随 SQLite 持久化（components 存储单元）。"));
children.push(h2("G.2　接口清单"));
children.push(table(
  ["方法", "路径", "说明"],
  [
    ["GET/POST", "/api/components", "组件列表（type/q 过滤）/ 新增（自动去重）"],
    ["GET", "/api/components/stats", "组件统计（类型分布/主机覆盖/关联漏洞）"],
    ["POST", "/api/components/extract", "从扫描提取组件（默认最近一次扫描）"],
    ["GET/PUT/DELETE", "/api/components/:id", "组件详情 / 更新 / 删除"],
    ["GET/POST", "/api/components/:id/vulns", "查看 / 关联漏洞"],
  ],
  [2200, 3400, 3400]
));
children.push(h2("G.3　实测记录（2026-11-16）"));
children.push(table(
  ["测试项", "结果"],
  [
    ["组件创建 + 名称/版本自动去重", "通过"],
    ["从扫描服务指纹自动提取（Tomcat/MySQL/nginx/OpenSSH）", "4 个组件，类型分类正确"],
    ["主机实例关联（IP:端口+服务）", "通过"],
    ["统计（总数/主机覆盖/类型分布）", "通过"],
    ["组件关联漏洞接口", "通过"],
  ],
  [4400, 4600]
));

children.push(pageBreak());

// ===== 附录 H：v3.7 安全加固（审计整改） =====
children.push(h1("附录 H　v3.7 安全加固（审计整改）"));
children.push(p("v3.7.0 依据 docs/code-audit.md 审计结果，修复全部高危/中危/低危项。"));
children.push(h2("H.1　修复清单"));
children.push(table(
  ["编号", "问题", "修复"],
  [
    ["H1", "存储型 XSS（前端未转义）", "新增 esc() 转义，所有用户可控字段插值包裹（83 处）"],
    ["H2", "SSRF（webhook 未校验）", "新增 _validate_url，默认拒绝私网/回环/保留地址"],
    ["H3", "命令执行边界", "统一危险命令拦截（rm/mkfs/dd/分区/关机等），终端与 WebShell 均生效"],
    ["M2", "CORS 全开", "默认关闭跨域，LINKSEC_CORS_ORIGINS 按需配置"],
    ["L2", "改密后旧 token 有效", "改密即吊销该用户全部 token"],
    ["L1", "依赖版本旧", "flask 3.1.3 / flask-cors 6.0.1 / anthropic 0.40.0 / gunicorn 23.0.0"],
    ["M1", "无 TLS", "新增 docker/nginx-tls.conf（HTTPS + CSP/X-Frame-Options 安全头）"],
  ],
  [900, 3000, 5100]
));
children.push(h2("H.2　新增环境变量"));
children.push(table(
  ["变量", "说明"],
  [
    ["LINKSEC_CORS_ORIGINS", "CORS 允许来源（逗号分隔，留空=仅同源）"],
    ["LINKSEC_SSRF_ALLOW_PRIVATE", "设 1 时允许机器人 webhook 指向内网（自建内网场景）"],
  ],
  [3200, 5800]
));
children.push(h2("H.3　部署安全建议"));
children.push(bullet("启用 HTTPS：docker/nginx-tls.conf 替换证书路径后启用。"));
children.push(bullet("终端/WebShell 仅在受控内网使用，审批模式开启，容器最小权限运行。"));
children.push(bullet("完整审计与残留风险见仓库 docs/code-audit.md。"));
children.push(h2("H.4　实测记录（2026-11-20）"));
children.push(table(
  ["测试项", "结果"],
  [
    ["危险命令拦截（rm/mkfs/dd/shred/重定向 /dev/sd）", "通过（终端 exec/stream 与 WebShell 均 403）"],
    ["SSRF：webhook 指向 127.0.0.1/169.254.169.254", "被拒绝"],
    ["前端 XSS：用户可控字段均已 esc 转义", "通过（83+70 处）"],
    ["改密后旧 token 失效", "通过"],
    ["依赖升级后导入与启动", "通过（flask 3.1.3 / anthropic 0.40.0）"],
  ],
  [4400, 4600]
));

children.push(pageBreak());

// ===== 附录 I：Ubuntu 测试版（v3.8.0-beta.1） =====
children.push(h1("附录 I　Ubuntu 测试版（v3.8.0-beta.1）"));
children.push(p("本测试版适配 Ubuntu 22.04/24.04，提高 UI 字号，并采用独立端口/服务/容器/数据卷，可与稳定版 v3.7.0 在同一台服务器上同时运行。"));
children.push(h2("I.1　端口与资源隔离"));
children.push(table(
  ["实例", "前端", "后端", "服务/容器标识"],
  [
    ["稳定版 v3.7.0", "80", "5000", "linksec-*"],
    ["测试版 v3.8.0-beta.1", "18080", "127.0.0.1:15000", "linksec-test-* / linksec-test.service"],
  ],
  [2200, 1400, 2400, 3000]
));
children.push(h2("I.2　Ubuntu Docker 测试栈"));
children.push(...code([
  "cp .env.test.example .env.test",
  "sudo docker compose -f docker-compose.test.yml --env-file .env.test up -d --build",
  "sudo docker compose -f docker-compose.test.yml ps",
  "curl http://127.0.0.1:18080/api/health",
]));
children.push(p("测试栈使用独立 Compose 项目名 linksec-test，容器与数据卷均带 test 前缀；前后端使用 host 网络，Nginx 监听 18080，后端仅监听回环 15000，后端不直接暴露公网。"));
children.push(h2("I.3　Ubuntu 原生 systemd 部署"));
children.push(...code([
  "sudo bash deploy-ubuntu/install-test.sh",
  "systemctl status linksec-test.service",
  "curl http://127.0.0.1:15000/api/health",
]));
children.push(bullet("应用：/opt/linksec-test；前端：/var/www/linksec-test；数据库：/var/lib/linksec-test/linksec-test.db。"));
children.push(bullet("systemd 服务用户 linksec-test（非 root），仅授予 CAP_NET_RAW/CAP_NET_ADMIN。"));
children.push(bullet("访问：http://<Ubuntu服务器IP>:18080；环境文件：/etc/linksec-test.env。"));
children.push(h2("I.4　大字体 UI"));
children.push(table(
  ["元素", "测试版字号"],
  [
    ["正文", "15px"], ["侧边导航", "13.5px"], ["表格正文", "12.5px"],
    ["输入框", "13.5px"], ["页面标题", "24px"], ["统计数字", "28px"],
  ],
  [4500, 4500]
));
children.push(note("测试版前端统一使用同源 /api：访问 :18080 时由测试 Nginx 反代至 :15000，不会误连稳定版 :5000。1200px/900px 以下自动切换紧凑布局。"));
children.push(h2("I.5　同机共存实测"));
children.push(table(
  ["测试项", "结果"],
  [
    ["稳定模拟服务 127.0.0.1:5000 与 beta Gunicorn 127.0.0.1:15000 同时监听", "通过"],
    ["beta /api/health 版本", "3.8.0-beta.1"],
    ["docker-compose.test.yml YAML 解析", "通过"],
    ["install-test.sh Bash 语法", "通过"],
    ["产品与 demo JavaScript 语法", "通过"],
  ],
  [5000, 4000]
));

children.push(pageBreak());

// ===== 附录 J：v3.9 多供应商与交付管线 =====
children.push(h1("附录 J　v3.9 多供应商与交付管线"));
children.push(h2("J.1　LLM 多供应商"));
children.push(p("新增 backend/llm_providers.py 抽象层，统一 chat 与工具调用协议："));
children.push(table(
  ["供应商", "配置", "默认 Base URL"],
  [
    ["Anthropic Claude", "llm_provider=anthropic", "官方 API（原生 SDK）"],
    ["智谱 GLM", "llm_provider=glm", "https://open.bigmodel.cn/api/paas/v4"],
    ["Z.ai GLM", "llm_provider=zai", "https://api.z.ai/api/paas/v4"],
    ["DeepSeek", "llm_provider=deepseek", "https://api.deepseek.com/v1"],
    ["Kimi（月之暗面）", "llm_provider=kimi", "https://api.moonshot.cn/v1"],
    ["通义千问", "llm_provider=qwen", "dashscope 兼容地址"],
    ["OpenAI / 自定义", "llm_provider=openai / openai_compatible", "https://api.openai.com/v1 / 自定义"],
  ],
  [2200, 2600, 4200]
));
children.push(bullet("配置优先级：系统设置页（即时生效）> 环境变量 LLM_PROVIDER/LLM_MODEL/LLM_API_KEY/LLM_BASE_URL > 旧 ANTHROPIC_API_KEY > mock。"));
children.push(bullet("系统设置页新增「AI 引擎配置」面板：供应商下拉、模型、API Key（已保存不回显）、Base URL（自动预设）。"));
children.push(bullet("Agent 工具循环兼容 OpenAI tool_calls 协议（归一化为内部 tool_use），GLM/DeepSeek 等可完整驱动扫描引擎工具。"));
children.push(h2("J.2　任务持久化补强"));
children.push(bullet("系统设置入 SQLite（settings 存储单元），重启保留。"));
children.push(bullet("启动时运行中/待处理任务自动标记 interrupted 并审计留痕。"));
children.push(h2("J.3　make release 交付管线"));
children.push(...code([
  "make release VERSION=v3.10.0        # 版本标记→打包→手册→提交→tag",
  "make release-push VERSION=v3.10.0   # 额外推送（触发 GitHub Actions Release）",
  "make test                           # py_compile + pyflakes",
  "make package VERSION=v3.10.0        # 仅打包 zip",
  "make docs                           # 仅生成部署手册 docx",
]));
children.push(bullet("scripts/release.sh 自动更新 frontend/backend/README 版本标记、打包 zip（排除数据/环境文件）、生成手册、提交与打 tag。"));
children.push(bullet("scripts/package.py 负责 zip 打包；scripts/generate_deploy_doc.js 为手册生成器（本手册即由其生成）。"));
children.push(h2("J.4　Postgres 迁移设计"));
children.push(p("docs/architecture/postgres-migration.md 给出存储后端抽象、双图数据模型 v2（资产图+探索图）、迁移步骤与兼容策略；计划 v4.0.0 实施，SQLite 单机路径保留。"));
children.push(h2("J.5　实测记录（2026-11-30）"));
children.push(table(
  ["测试项", "结果"],
  [
    ["GLM 协议 analyze（假服务端端到端）", "通过（usage/model 正确）"],
    ["GLM 协议 Agent 工具循环（tool_calls→list_assets）", "通过"],
    ["系统设置保存后即时生效 + 重启恢复", "通过"],
    ["重启后 running 任务 → interrupted + 审计", "通过"],
    ["无 Key mock 回退", "通过"],
    ["前端 JS 语法", "通过"],
  ],
  [4400, 4600]
));

children.push(pageBreak());

// ===== 附录 K：报告导出与工具巡检（v3.10） =====
children.push(h1("附录 K　报告导出与工具巡检（v3.10）"));
children.push(h2("K.1　报告预览与下载（扫描级接口）"));
children.push(p("扫描报告支持预览与多格式下载能力，报告不再局限于 Markdown："));
children.push(table(
  ["格式", "实现", "说明"],
  [
    ["Markdown (.md)", "原文直出", "默认格式，附 Content-Disposition 文件名"],
    ["HTML (.html)", "轻量渲染", "适合浏览器内审阅/转发"],
    ["Word (.docx)", "python-docx", "结构化标题/列表/加粗，适合正式提交"],
    ["PDF (.pdf)", "reportlab（Python 版）/ freetype 图片式（Go 版 v4.0）", "Python 版 A4 版式；Go 版运行时发现系统 CJK 字体渲染，无系统依赖（建议装 fonts-noto-cjk）"],
  ],
  [2000, 2400, 4600]
));
children.push(bullet("接口（扫描级）：GET /api/ai/report/<scan_id>/preview 返回结构化内容块；GET /api/ai/report/<scan_id>/export?format=md|html|docx|pdf 下载指定格式（注：v3.10 早期文档曾误写为项目级 /api/projects/<pid>/report/*，实际以扫描级为准）。"));
children.push(bullet("前端项目详情页提供「报告预览 / 下载」操作按钮，可一次生成全套四种格式。"));
children.push(bullet("导出模块位于 backend/report_export.py，新增依赖 python-docx==1.1.2、reportlab==4.2.5。"));
children.push(h2("K.2　C2 / WebShell 功能收敛（新版本隐藏）"));
children.push(bullet("默认关闭：c2_enabled=False、webshell_enabled=False，前端侧边栏不再展示对应入口，后端路由返回「功能已禁用」。"));
children.push(bullet("系统设置页保留管理员开关（C2/WebShell 开关），确有业务需要时由管理员显式启用。"));
children.push(bullet("v3.10 修复了 settings 默认值写入副本不生效的缺陷（默认值改为直接写入真实设置字典），开关状态持久化到 SQLite。"));
children.push(h2("K.3　渗透测试工具自动巡检（一级目录）"));
children.push(p("左侧导航新增「工具巡检」一级分组，与分析报告、系统等平级："));
children.push(bullet("backend/tools_center.py 内置 13 种工具定义：nmap、masscan、nikto、hydra、enum4linux、whatweb、gobuster、smbclient、nuclei、subfinder、ffuf、sqlmap、curl。"));
children.push(bullet("GET /api/tools/status 巡检各工具安装状态（which 探测），汇总缺失清单并生成修复命令。"));
children.push(bullet("POST /api/tools/install 以 root 身份自动安装缺失工具（apt/pip）；非 root 运行则返回手工安装命令。"));
children.push(bullet("前端工具巡检页显示各工具健康度徽标与「一键修复」按钮，全部就绪时展示绿色状态。"));
children.push(h2("K.4　实测记录（2026-11-30）"));
children.push(table(
  ["测试项", "结果"],
  [
    ["报告预览（21 个内容块）", "通过"],
    ["报告导出 docx / pdf / md / html 四种格式", "全部 HTTP 200，文件有效（docx 为合法 OOXML）"],
    ["工具巡检 13 项定义 + 状态探测", "通过（沙箱内 curl 就绪、其余缺失并给出安装命令）"],
    ["root 安装命令 / 非 root 手工命令", "正确"],
    ["c2_enabled / webshell_enabled 默认值", "修复后返回 False（此前为 None）"],
    ["前端 JS 语法", "通过"],
  ],
  [4400, 4600]
));

children.push(pageBreak());

// ===== 附录 L：智能体与角色管理（v3.11） =====
children.push(h1("附录 L　智能体与角色管理（v3.11）"));
children.push(h2("L.1　智能体管理（一级导航「智能体」）"));
children.push(p("新增 backend/agents.py 智能体中心，内置四个命名智能体，每个智能体绑定职责、系统提示词、模型与工具白名单："));
children.push(table(
  ["智能体", "职责", "默认工具白名单"],
  [
    ["侦察智能体（recon）", "信息收集", "nmap / masscan / subfinder / whatweb / gobuster / ffuf"],
    ["分析智能体（analyst）", "漏洞分析", "nuclei / nikto / sqlmap / enum4linux / smbclient"],
    ["利用智能体（exploit）", "攻击验证", "hydra / sqlmap / curl"],
    ["报告智能体（reporter）", "报告生成", "无（纯分析，输出五段式报告）"],
  ],
  [2200, 2000, 4800]
));
children.push(bullet("接口：GET/POST /api/agents、PUT/DELETE /api/agents/<id>、POST /api/agents/<id>/toggle；写操作 admin-only。"));
children.push(bullet("内置智能体可编辑/禁用、不可删除；自定义智能体可增删改。智能体数据持久化到 SQLite（agents 存储单元）。"));
children.push(bullet("AI 编排联动：supervisor 模式优先以启用中的命名智能体作为专家视角，编排结果附带参与智能体清单。"));
children.push(h2("L.2　报告智能体提示词规范（五段式）"));
children.push(bullet("授权状态：授权由系统与组织前置裁决，对授权本身不质疑、不核实、不反问；基于既有证据推进交付。"));
children.push(bullet("输入前置条件：缺失目标信息/范围/证据来源/阶段结论时，先返回缺失信息清单，等待补齐后再生成报告。"));
children.push(bullet("禁止项：不输出武器化利用细节（payload/绕过参数/攻击脚本）；不再调度其他子代理。"));
children.push(bullet("输出格式：1) Executive Summary　2) Findings & Evidence　3) Timeline & Process　4) Remediation Roadmap　5) Appendix。"));
children.push(bullet("边渗透边记录：确认认知立即 upsert_project_fact、验证漏洞立即 record_vulnerability；无上述工具时在交付物末尾给出「待落库」结构化条目。"));
children.push(bullet("内置模板版本化（tpl_ver=2）：已部署实例启动时自动升级提示词，保留启用状态与自定义模型绑定。"));
children.push(h2("L.3　角色管理（自定义角色 + 权限组合）"));
children.push(p("rbac.py 新增 18 项权限目录 PERM_CATALOG，支持自定义角色增删改："));
children.push(bullet("接口：GET /api/roles/catalog（权限目录）、POST /api/roles、PUT/DELETE /api/roles/<id>；写操作 admin-only（roles 资源段内置保护）。"));
children.push(bullet("内置角色（admin/operator/viewer）不可修改/删除；仍有用户引用的自定义角色禁止删除（需先迁移用户）。"));
children.push(bullet("自定义角色可直接用于新建用户，权限逐项精确生效（如仅有 scan:write 时，写漏洞接口返回 403、写扫描任务放行、GET 只读开放）。"));
children.push(bullet("前端「用户与角色」页升级：角色卡片展示权限标签、用户数、编辑/删除按钮；新建用户角色下拉动态加载（含自定义角色）。"));
children.push(h2("L.4　实测记录（2026-11-30）"));
children.push(table(
  ["测试项", "结果"],
  [
    ["角色创建 → 用户挂载 → 登录（自定义角色）", "通过（must_change_password 正常）"],
    ["权限精确生效（无 vuln:write 被 403 / scan:write 放行 / GET 开放）", "通过"],
    ["智能体 CRUD / 启停 / 内置删除保护", "通过"],
    ["禁用智能体后编排名册即时排除", "通过"],
    ["报告智能体提示词迁移（tpl_ver 2，含授权状态/五段式/边渗透边记录）", "通过"],
    ["前端与演示 JS 语法", "通过"],
  ],
  [4400, 4600]
));

children.push(pageBreak());

// ===== 附录 M：v3.12 知识库闭环修复 =====
children.push(h1("附录 M　v3.12 知识库闭环修复"));
children.push(p("v3.12.0 为「问题知识库闭环版」，一次性修复部署验证报告与代码核查确认的 5 项问题（KB-01/03/04/09/10），并完成 KB-08 文档补强。问题台账见仓库 docs/问题知识库.md。"));
children.push(h2("M.1　KB-01：无状态签名 token（P0 会话分裂根治）"));
children.push(bullet("登录 token 由 gunicorn 进程内存表改为 itsdangerous 签名令牌（Flask 自带依赖，无新增组件）。"));
children.push(bullet("签名密钥：环境变量 LINKSEC_SECRET 优先；未设置时首次启动生成并持久化到 SQLite（auth_secret 存储单元），多 worker / 多实例共享校验。"));
children.push(bullet("改密吊销：token 内嵌密码版本指纹 pv=sha256(pwd_hash) 前 12 位，改密后旧 token 全部失效（保留 v3.7 语义）。"));
children.push(bullet("注销：进程内黑名单（无状态令牌折衷，跨 worker 注销依赖 TTL=24h 与改密吊销）。"));
children.push(bullet("升级说明：v3.11 及更早的旧 token 在升级重启后失效，用户需重新登录一次。"));
children.push(h2("M.2　KB-03：推理模型思考预算兼容"));
children.push(bullet("环境变量 LLM_THINKING：disabled（默认）——DeepSeek 系请求携带 thinking:{\"type\":\"disabled\"} 关闭深度思考，避免思考 token 挤占输出预算。"));
children.push(bullet("enabled——保留思考过程，max_tokens 下限自动提升至 4096。"));
children.push(bullet("正文为空且响应仅含 reasoning_content 时抛出明确诊断（提示设置 LLM_THINKING=disabled），不再静默返回空正文。"));
children.push(h2("M.3　KB-09/10：扫描工具记录真实化与完成门槛"));
children.push(bullet("tools_used 仅在工具实际执行后记录（修复「阶段进入即记录」的假阳性）；新增 skipped_stages（跳过节段清单）与 warnings（警告计数）。"));
children.push(bullet("完成门槛：含工具阶段却 0 工具实际执行 → 状态置 failed 并提示先通过「工具巡检」修复缺失工具；存在警告 → completed_with_warnings。"));
children.push(bullet("前端扫描历史：新增状态徽标（完成(有警告)×N / 失败）与「日志(N跳过)」弹窗，展示实际执行工具、跳过节段、警告数与完整日志。"));
children.push(h2("M.4　KB-04/08：部署文案与配置说明"));
children.push(bullet("linksec-test.service 的 Description 改用 __VERSION__ 占位符，install-test.sh 以 VER 变量注入（sed 管道，源文件保持幂等）；release.sh 版本标记时同步 VER 行。"));
children.push(bullet("前端扫描配置下拉注明阶段差异：快速侦察（仅发现+端口，无漏洞扫描）/ 全面渗透（含漏洞/Web 扫描），避免验收误用配置。"));
children.push(h2("M.5　实测记录（2026-11-30）"));
children.push(table(
  ["测试项", "结果"],
  [
    ["跨 worker token 校验（双 RBAC 实例共享 secret）", "通过"],
    ["改密吊销旧 token / 篡改 token 拒绝 / logout 黑名单", "通过"],
    ["thinking=disabled 请求携带 thinking 参数、enabled 时 max_tokens≥4096", "通过（假服务端验证）"],
    ["reasoning_content 空正文诊断", "通过"],
    ["沙箱工具缺失扫描 → failed + skipped_stages + warnings", "通过"],
    ["前端 JS 语法 / install-test.sh bash 语法", "通过"],
  ],
  [4400, 4600]
));

children.push(pageBreak());

// ===== 附录 N：v3.13 小改版（收敛/自动修复/编排/demo PDF） =====
children.push(h1("附录 N　v3.13 小改版"));
children.push(h2("N.1　收敛「终端」功能 + 路由守卫补全"));
children.push(bullet("新增 terminal_enabled 开关（默认关闭）：前端隐藏终端入口、系统设置页开关控制；后端 /api/terminal/* 关闭时返回 403。"));
children.push(bullet("补全 v3.10 收敛的路由守卫：/api/c2/*、/api/webshells/* 在开关关闭时同样返回 403（此前仅隐藏入口），统一 _converge() 装饰器实现。"));
children.push(h2("N.2　工具巡检自动修复"));
children.push(bullet("POST /api/tools/repair-all：批量自动安装全部缺失工具（逐项 try_install，含 apt/go 与结果校验），返回 repaired/failed/summary。"));
children.push(bullet("前端「自动修复全部缺失」按钮 + 修复结果弹窗（成功/失败清单、失败项手工命令、重新巡检）。"));
children.push(h2("N.3　智能体管理"));
children.push(bullet("单智能体运行：POST /api/agents/<id>/run——按该智能体职责（系统提示词）与工具白名单自主执行；白名单外工具不可用；报告智能体（无工具）为纯分析。"));
children.push(bullet("编排中心：POST /api/agents/orchestrate——选定参与智能体 + 编排模式（single/deep/plan-execute/supervisor），返回分工结论与监督汇总。"));
children.push(bullet("执行记录：GET /api/agents/runs——SQLite 持久化（保留最近 100 条）；前端「智能体列表 / 编排中心 / 执行记录」三页签。"));
children.push(h2("N.4　demo PDF 真实生成"));
children.push(bullet("演示 HTML 报告下载的 PDF 选项不再仅提示：内置离线最小 PDF 生成器（canvas 渲染中文 → 每页 JPEG → PDF 1.4 封装），点击即下载真实可打开的 PDF。"));
children.push(bullet("产品后端 PDF 仍由 reportlab 生成（v3.10 起，HTTP 200 已实测），两者互不影响。"));
children.push(h2("N.5　实测记录（2026-11-30）"));
children.push(table(
  ["测试项", "结果"],
  [
    ["收敛守卫（terminal/c2/webshells 默认 403）", "通过"],
    ["repair-all（沙箱非 root 返回 12 项手工命令）", "通过"],
    ["agent run / orchestrate / runs 端到端", "通过"],
    ["demo PDF 容器（pypdf 校验页数/MediaBox/图像，无 startxref 告警）", "通过"],
    ["前后端与 demo JS 语法 / py_compile", "通过"],
  ],
  [4400, 4600]
));

children.push(pageBreak());

// ===== 附录 O：v3.14 源码审计与 HeroUI 升级 =====
children.push(h1("附录 O　v3.14 源码审计与 HeroUI 升级"));
children.push(h2("O.1　自然语言源码审计（移植 ocr-agent 编排模式）"));
children.push(p("v3.14.0 将 ocr-agent（自然语言 → 扫描计划 → 异步审计 → Web 看板）的编排模式移植进平台后端 backend/code_audit.py："));
children.push(bullet("意图解析：仓库目录树（限深、跳过 .git/node_modules/vendor）+ 用户自然语言需求 → LLM 输出扫描计划 JSON（rationale / exclude / tasks[]）；复用平台 LLM Provider 配置（供应商/Key 与 AI 分析一致），无 Key 回退 mock 规划器，并对任务路径做存在性校验防 LLM 幻觉。"));
children.push(bullet("执行引擎：优先调用 OpenCodeReview CLI（npm i -g @alibaba-group/open-code-review；ocr scan --repo --path --background --exclude --format json）；未安装时使用内置演示 findings 生成器（8 类漏洞模板按需求关键词映射），保证离线全流程可演示。"));
children.push(bullet("作业模型：pending → planning → running → done/failed；日志流实时轮询；SQLite 持久化，重启时中断标记 interrupted。"));
children.push(bullet("接口：POST /api/code-audit/plan、POST /api/code-audit/jobs、GET /api/code-audit/jobs/<id>、GET /api/code-audit/jobs。"));
children.push(bullet("前端：左侧一级导航「源码审计」——需求输入 → 计划预览（人工确认）→ 实时轮询 → KPI 统计 + 发现表（严重度/类别/文件:行/修复建议）+ 日志流 + 历史作业。"));
children.push(h2("O.2　HeroUI 风格 UI 升级（v3.14.0-UI1）"));
children.push(bullet("设计令牌对齐 HeroUI 默认主题：主色 #006FEE、成功 #17c964、警告 #f5a524、危险 #f31260；Inter 字体；圆角 8/12/14px；柔和分层阴影；按钮/卡片/导航/徽标/表格/表单/弹窗/KPI 卡片现代化（焦点环、悬浮提升、激活态药丸）。"));
children.push(bullet("Claude Desktop 接入 HeroUI MCP：Pro MCP（https://mcp.heroui.pro/mcp，需 Pro Token，覆盖 Pro+OSS 双包文档）或免费 OSS MCP（npx @heroui/react-mcp）；配置样例见交付目录 claude_desktop_config_heroui.json 与 HeroUI_MCP_接入指南.md。"));
children.push(bullet("本平台前端为离线单文件 HTML（无 React/Tailwind），采用「设计语言对齐」方式应用 HeroUI 令牌；后续如需原生 HeroUI React 组件可规划独立前端重构。"));
children.push(h2("O.3　实测记录（2026-11-30）"));
children.push(table(
  ["测试项", "结果"],
  [
    ["审计计划生成（mock planner：5 任务 + 排除模式 + 路径校验）", "通过"],
    ["审计作业端到端（20 条发现 / 严重度统计 / 日志流 / 引擎降级检测）", "通过"],
    ["重启中断标记（interrupted）", "通过"],
    ["前端与 demo JS 语法 / py_compile", "通过"],
  ],
  [4400, 4600]
));

children.push(pageBreak());

// ===== 附录 P：v4.0 Go 后端 =====
children.push(h1("附录 P　v4.0 Go 后端（Go 化 + Postgres 合并里程碑）"));
children.push(p("v4.0.0 交付全新 Go 后端（goserver/，约 5,300 行），与 Python 版 API 契约完全对齐——前端零改动，双后端可在同一台服务器并存迁移。"));
children.push(h2("P.1　部署方式（单二进制）"));
children.push(bullet("安装：sudo bash deploy-go/install.sh（构建纯静态二进制 → systemd 服务 linksec-go.service，无 venv/gunicorn）。"));
children.push(bullet("端口：默认 127.0.0.1:15001（LINKSEC_GO_ADDR），与 Python 版 15000 并存；切换时改为 15000 并同步 Nginx 反代即可。"));
children.push(bullet("配置：/etc/linksec-go.env——LINKSEC_PG_DSN（存在则 Postgres，否则 SQLite）、LINKSEC_DB、LINKSEC_SECRET、LLM_*。"));
children.push(h2("P.2　存储双后端"));
children.push(bullet("Postgres：pgx 驱动，表 kv(k text primary key, v jsonb)；生产推荐。"));
children.push(bullet("SQLite：与 Python 版 linksec.db 同构（同一张 kv 表），可直接读取旧库——单机迁移零成本。"));
children.push(h2("P.3　契约验收结果（2026-11-30 双后端对照实测）"));
children.push(table(
  ["测试项", "结果"],
  [
    ["31 项 GET 端点契约对照（状态码一致）", "0 不一致"],
    ["10 项写操作契约对照（projects/chains/knowledge/skills/tasks/assets/components/bots/roles/agents）", "0 不一致"],
    ["审批流（approval_mode 下高危操作生成审批单 → approve/deny）", "通过"],
    ["扫描 failed 语义 / 改密吊销 / 重启持久化恢复", "通过"],
    ["报告四格式导出（docx 合法 OOXML、pdf 经 pypdf 校验）", "通过"],
    ["收敛守卫（C2/WS/终端 403）与危险命令拦截", "通过"],
    ["go vet / go build（CGO_ENABLED=0）", "通过"],
  ],
  [4400, 4600]
));
children.push(h2("P.4　已知差异备案"));
children.push(bullet("收敛守卫顺序：终端/C2/WebShell 关闭时 Go 版直接 403；Python 版审批钩子先生成 202 审批单（函数内守卫后置）。Go 版语义更合理。"));
children.push(bullet("PDF 中文渲染：图片式 PDF，运行时发现系统 CJK 字体（Noto Sans CJK / 文泉驿，含 TTC 首字体提取）；建议部署机安装 fonts-noto-cjk。"));
children.push(bullet("真实 LLM 供应商接入（openai_compatible/anthropic 协议）在后续迭代补齐，当前为 mock 分析。"));
children.push(bullet("Python 版（backend/）保留为兼容与对照基线；待 Go 版经过完整验收后，按需停用。"));
children.push(h2("P.5　结构速览"));
children.push(...code([
  "goserver/",
  "├── cmd/linksec/          入口（信号处理/优雅退出）",
  "└── internal/",
  "    ├── config/           环境配置",
  "    ├── store/            SQLite（旧库同构）/ Postgres（pgx）",
  "    ├── model/            核心数据结构",
  "    ├── rbac/             无状态 token / scrypt / 角色 CRUD / gate",
  "    ├── scanner/          扫描引擎（v3.12 语义）",
  "    ├── report/           报告导出 md/html/docx/pdf",
  "    └── httpapi/          114 路由与状态装配",
]));

children.push(pageBreak());

// ===== 附录 Q：外部 MCP 工具（v4.3.0） =====
children.push(h1("附录 Q　外部 MCP 工具（v4.3.0）"));
children.push(h2("Q.1　功能概述"));
children.push(p("v4.3.0 为 Go 后端新增 MCP 客户端模块（goserver/internal/mcpclient/）：平台按配置连接外部 MCP 服务器（stdio 与 streamable HTTP 两种传输），把外部 MCP 工具动态注册进 AI 智能体的工具体系，智能体循环可调用外部工具，每次调用（含被门控拒绝的调用）都会记录为攻击链证据节点（证据链 agent-tools-evidence）。"));
children.push(p("平台自身不对外提供 MCP 服务端能力，仅作为客户端消费外部 MCP 工具。无 mcp.json 配置文件时平台行为与旧版本完全一致。"));
children.push(h2("Q.2　配置 mcp.json"));
children.push(p("配置文件路径：goserver 工作目录下的 mcp.json（可用环境变量 LINKSEC_MCP_CONFIG 指定）。仓库内提供 goserver/mcp.json.example 模板。字段说明："));
children.push(table(
  ["字段", "说明"],
  [
    ["name", "server 名称（工具函数名使用 mcp__<server>__<tool> 前缀）"],
    ["transport", "传输类型：stdio（平台自启动子进程）或 http（streamable HTTP）"],
    ["command / args / env", "stdio 专用：启动命令、参数、附加环境变量"],
    ["url", "http 专用：streamable HTTP 端点（如 http://127.0.0.1:9000/mcp）"],
    ["enabled", "是否启用（false 时其工具不可见、调用被确定性拒绝）"],
    ["tools_allowlist", "工具白名单（可选；配置后仅放行的工具对外可见、可调用）"],
  ],
  [2400, 5000]
));
children.push(p("全局参数：max_calls_per_session（每会话外部调用预算，默认 50）、call_timeout_seconds（单次调用超时，默认 30）、result_dir（超限结果落盘目录，默认 data/tool_results/）。"));
children.push(h2("Q.3　安全门控（代码级强制）"));
children.push(table(
  ["门控项", "规则"],
  [
    ["enabled", "enabled=false 的 server 一律拒绝调用（门控原因随响应与证据记录返回）"],
    ["tools_allowlist", "未放行的工具一律拒绝"],
    ["参数大小", "单次调用参数 JSON 上限 32KB"],
    ["会话预算", "每 agent 会话外部工具调用次数上限（默认 50）"],
    ["超时", "单次调用超时（默认 30s，可配）"],
    ["结果大小", "结果上限 50KB，超出截断并把完整内容落盘到 data/tool_results/"],
  ],
  [2400, 5600]
));
children.push(h2("Q.4　API 与示例"));
children.push(p("两个新 API 仅供内部服务调用（需请求头 X-LinkSec-Internal: <LINKSEC_INTERNAL_TOKEN>，未配置令牌时返回 401）："));
children.push(p("GET /api/tools —— 返回内部工具白名单 + 已启用外部 MCP 工具的 OpenAI function schema 合并清单。"));
children.push(...code([
  'curl http://127.0.0.1:15001/api/tools -H "X-LinkSec-Internal: <token>"',
  '# {"internal":[7 项],"external":[{"name":"mcp__fs__read_file",...}],"total":...}',
]));
children.push(p("POST /api/tools/call —— 统一执行入口（name 为外部工具函数名）。响应含 content 与 meta（server/tool/args_summary/result_summary/elapsed_ms/gated/gate_reason）。"));
children.push(...code([
  'curl -X POST http://127.0.0.1:15001/api/tools/call \\',
  '  -H "X-LinkSec-Internal: <token>" -H "Content-Type: application/json" \\',
  '  -d \'{"name":"mcp__fs__read_file","args":{"path":"/srv/probe.txt"},"conversation_id":"conv-1"}\'',
  '# {"content":"...文件内容...","is_error":false,"meta":{"server":"fs","tool":"read_file",',
  '#   "args_summary":"{...}","result_summary":"...","elapsed_ms":7,"gated":false}}',
]));
children.push(p("Python 版后端通过同一组 API 转发：智能体循环（_real_agent）动态追加外部工具 schema，mcp__* 调用统一经 Go 网关执行；被门控拒绝时，门控原因写入 agent 返回的 tool_calls 记录。"));
children.push(h2("Q.5　最小可复现示例（filesystem MCP）"));
children.push(p("仓库内 scripts/mcp_demo/ 提供端到端演示：接入 filesystem MCP 服务器，智能体实际调用一次外部工具并输出证据记录（含 stub LLM，无需真实 API Key）。步骤："));
children.push(bullet("安装依赖：npm install @modelcontextprotocol/server-filesystem（Node 22+）。"));
children.push(bullet("配置 mcp.json：启用 fs 服务器并设置 tools_allowlist。"));
children.push(bullet("启动 goserver（设置 LINKSEC_MCP_CONFIG / LINKSEC_INTERNAL_TOKEN）与 stub LLM。"));
children.push(bullet("启动 Python 后端（LLM_BASE_URL 指向 stub），创建智能体任务，观察 tool_calls 与证据链 agent-tools-evidence。"));
children.push(h2("Q.6　已知限制"));
children.push(bullet("并发：单个 MCP server 的会话串行复用（调用级互斥）；多 server 之间并行。"));
children.push(bullet("stdio 传输：子进程由平台直接拉起，command 需在 PATH 中（Windows 下注意 npx/npm 脚本需用 cmd 包装或绝对路径）；子进程崩溃后下次调用自动重建会话。"));
children.push(bullet("http 传输：仅 streamable HTTP（2025-06-18 协议）；服务端需支持 POST 会话流与 SSE。"));
children.push(bullet("外部工具清单缓存 60s（Python 侧 TTL）；修改 mcp.json 需重启 goserver 生效。"));
children.push(bullet("构建依赖：MCP 客户端使用 modelcontextprotocol/go-sdk v1.4.0，构建需要 Go 1.24+（deploy-go/install.sh 已自动处理）。"));
children.push(bullet("会话预算按 conversation_id 计数；conversation_id 为空时不计预算（仍受其余门控约束）。"));

children.push(new Paragraph({ spacing: { before: 400 }, alignment: AlignmentType.CENTER, children: [new TextRun({ text: "— 全文完 —", color: "808080", size: 20, font: FONT })] }));

// ---------- 文档对象 ----------
const doc = new Document({
  numbering: {
    config: [
      {
        reference: "bullet-list",
        levels: [
          { level: 0, format: LevelFormat.BULLET, text: "•", alignment: AlignmentType.LEFT,
            style: { paragraph: { indent: { left: convertInchesToTwip(0.3), hanging: convertInchesToTwip(0.2) } } } },
        ],
      },
      {
        reference: "step-list",
        levels: [
          { level: 0, format: LevelFormat.DECIMAL, text: "%1.", alignment: AlignmentType.LEFT,
            style: { paragraph: { indent: { left: convertInchesToTwip(0.4), hanging: convertInchesToTwip(0.25) } } } },
        ],
      },
    ],
  },
  styles: {
    default: {
      document: { run: { font: FONT, size: 21 } },
    },
  },
  sections: [{
    properties: {
      page: { margin: { top: 1440, bottom: 1440, left: 1440, right: 1440 } },
    },
    headers: {
      default: new Header({
        children: [new Paragraph({
          alignment: AlignmentType.RIGHT,
          children: [new TextRun({ text: "LinkSec·AutoTest AI 安装部署与运维手册", size: 16, color: "808080", font: FONT })],
        })],
      }),
    },
    footers: {
      default: new Footer({
        children: [new Paragraph({
          alignment: AlignmentType.CENTER,
          children: [
            new TextRun({ text: "第 ", size: 16, color: "808080", font: FONT }),
            new TextRun({ children: [PageNumber.CURRENT], size: 16, color: "808080", font: FONT }),
            new TextRun({ text: " 页 / 共 ", size: 16, color: "808080", font: FONT }),
            new TextRun({ children: [PageNumber.TOTAL_PAGES], size: 16, color: "808080", font: FONT }),
            new TextRun({ text: " 页", size: 16, color: "808080", font: FONT }),
          ],
        })],
      }),
    },
    children,
  }],
});

const out = process.argv[2] || "/sessions/jolly-upbeat-galileo/mnt/Downloads/LinkSec_AutoTest_AI_部署手册.docx";
Packer.toBuffer(doc).then(buf => {
  fs.writeFileSync(out, buf);
  console.log("WROTE " + out + " (" + buf.length + " bytes)");
});
