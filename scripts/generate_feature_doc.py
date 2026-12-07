# -*- coding: utf-8 -*-
"""
LinkSec·AutoTest AI — 功能介绍文档生成器（docx）
基于功能演示 demo（v4.0.0-UI1）的演示内容，逐模块分析与讲解；不含部署环节。
用法：python3 scripts/generate_feature_doc.py [输出路径]
"""
import sys

from docx import Document
from docx.shared import Pt, RGBColor, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT

ACCENT = RGBColor(0x0F, 0x1E, 0x3D)
BLUE = RGBColor(0x00, 0x6F, 0xEE)
GRAY = RGBColor(0x59, 0x59, 0x59)
RED = RGBColor(0xC0, 0x00, 0x00)

doc = Document()
style = doc.styles['Normal']
style.font.name = 'Calibri'
style.font.size = Pt(10.5)
style.element.rPr.rFonts.set(
    '{http://schemas.openxmlformats.org/wordprocessingml/2006/main}eastAsia', '微软雅黑')


def h1(text):
    p = doc.add_heading(text, level=1)
    for r in p.runs:
        r.font.color.rgb = ACCENT
    return p


def h2(text):
    return doc.add_heading(text, level=2)


def p(text, bold=False, color=None, size=None):
    par = doc.add_paragraph()
    run = par.add_run(text)
    run.bold = bold
    if color:
        run.font.color.rgb = color
    if size:
        run.font.size = Pt(size)
    return par


def bullet(text, bold_head=None):
    par = doc.add_paragraph(style='List Bullet')
    if bold_head:
        r = par.add_run(bold_head)
        r.bold = True
    par.add_run(text)
    return par


def table(headers, rows, widths=None):
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = 'Light Grid Accent 1'
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, h in enumerate(headers):
        cell = t.rows[0].cells[i]
        cell.text = h
        for par in cell.paragraphs:
            for r in par.runs:
                r.bold = True
    for row in rows:
        cells = t.add_row().cells
        for i, v in enumerate(row):
            cells[i].text = v
    if widths:
        for i, w in enumerate(widths):
            for row in t.rows:
                row.cells[i].width = Cm(w)
    return t


# ===== 封面 =====
doc.add_paragraph()
title = doc.add_paragraph()
title.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = title.add_run('LinkSec·AutoTest AI')
r.bold = True
r.font.size = Pt(36)
r.font.color.rgb = ACCENT
sub = doc.add_paragraph()
sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = sub.add_run('功能介绍与演示讲解')
r.bold = True
r.font.size = Pt(26)
ver = doc.add_paragraph()
ver.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = ver.add_run('基于功能演示 demo v4.0.0-UI1 · 2026-11-30')
r.font.size = Pt(13)
r.font.color.rgb = GRAY
doc.add_paragraph()
warn = doc.add_paragraph()
warn.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = warn.add_run('本平台仅供已获授权的渗透测试使用。请确保已取得目标系统的书面授权，非法扫描可能违反法律法规。')
r.bold = True
r.font.size = Pt(10)
r.font.color.rgb = RED
doc.add_page_break()

# ===== 一、阅读说明 =====
h1('一、文档说明')
p('本文档以《LinkSec·AutoTest AI 功能演示 demo》（v4.0.0-UI1，单文件离线 HTML）的演示内容为对象，'
  '逐模块分析讲解页面展示的功能、演示数据与业务含义，帮助读者快速理解平台能力边界。')
bullet('，所有数据均为内置演示样本（如 CVE-2017-0144、CVE-2021-44228 等），不涉及真实目标。', '演示数据')
bullet('，demo 中标注「演示模式」的交互为前端模拟；实际产品由 Go 后端（v4.0.0）真实驱动扫描工具与 AI 编排。', '演示模式')
bullet('，本文档不包含安装部署、运维调优内容；如需部署请参阅《安装部署与运维手册》。', '范围')
p('平台定位：面向授权红队与安全评估场景的自动化渗透测试平台，覆盖「资产 → 扫描 → 漏洞 → 攻击链 → 报告」'
  '全生命周期，并叠加 AI 编排（智能体）、源码审计与多角色治理能力。')

# ===== 二、平台总览 =====
h1('二、平台总览与界面风格')
h2('2.1 界面构成')
p('demo 界面由四部分组成：顶部栏（平台标识、版本徽标、用户信息）、左侧分组导航（作战中心/渗透工具/工具巡检/'
  '源码审计/智能体/知识与技能/分析报告/系统 七个一级分组）、主内容区（随导航切换）与底部 AI 引擎状态条。')
p('界面采用 HeroUI 风格设计语言（v3.14.0-UI1）：#006FEE 主色、Inter 字体、8/12/14px 圆角体系、柔和分层阴影、'
  '焦点环与悬浮提升效果；深色安全主题配合开机粒子动画（莱茵生命风格），兼顾专业性与辨识度。')
h2('2.2 演示模式说明')
bullet('：所有接口返回为内置样本，可完整走通登录、扫描、审批、报告、审计全流程，无需真实环境。', '离线可运行')
bullet('：演示中明确区分「真实后端能力」与「前端模拟」，如报告 PDF 下载在 demo 中即为真实生成（离线 PDF 生成器）。', '真实与模拟')
bullet('：演示数据与产品数据结构一致（资产、漏洞、扫描、项目等字段对齐），便于验收时对照。', '数据同构')

# ===== 三、登录与身份验证 =====
h1('三、登录与身份验证（RBAC）')
h2('3.1 开机与登录')
p('demo 启动后播放开机动画（深绿网格背景 + 粒子数据流 + 平台自检日志），随后进入登录层。演示账号：'
  'admin / admin123（管理员）、operator / Test@123（操作员）、viewer / Test@123（观察员）。')
h2('3.2 角色与权限')
table(['角色', '定位', '典型权限'], [
    ['管理员 admin', '平台治理', '全部权限（含用户/角色/机器人/审批管理）'],
    ['操作员 operator', '安全运营', '扫描/漏洞/资产/攻击链/知识库/技能/任务等写权限'],
    ['观察员 viewer', '审计视角', '只读（全部 GET 接口）'],
], widths=[4, 4, 8])
p('v3.11 起支持自定义角色：管理员可在「用户与角色」页新建角色并勾选 18 项权限（扫描任务、漏洞管理、资产管理、'
  '攻击链、项目管理、报告/AI、C2、WebShell、终端、知识库、技能包、任务、机器人、审批、用户、角色、智能体、系统设置），'
  '实现细粒度授权。')
bullet('登录保护：未登录访问 API 返回 401；token 为无状态签名（v3.12），改密后旧会话自动吊销。', )
bullet('首次登录强制修改默认密码；新建用户默认开启强制改密标记。', )
bullet('审计留痕：登录、改密、创建、删除等操作全部写入审计日志。', )

# ===== 四、作战中心 =====
h1('四、作战中心（核心作战链路）')
h2('4.1 总览面板')
p('总览面板聚合展示安全态势：按严重度统计的漏洞分布（严重/高危/中危/低危）、风险评分、运行中扫描的七阶段进度'
  '（主机发现→端口扫描→服务枚举→漏洞扫描→Web 扫描→AI 分析→报告生成）与目标输入区（快速发起扫描）。')
p('演示数据：4 条严重漏洞（MS17-010、Log4Shell、SMBGhost、FortiOS SSL VPN）+ 1 条高危（Heartbleed），风险评分 8.6。')
h2('4.2 项目管理（含报告预览与下载）')
p('项目卡片承载渗透测试的授权范围管理：项目名称、描述、目标范围（scope）、关联漏洞与创建时间。')
bullet('报告预览（v3.10）：以内容块形式预览五段式报告结构（执行摘要/漏洞统计/关键发现/修复优先级/AI 分析）。', )
bullet('多格式下载：Markdown、HTML、Word(.docx)、PDF 四种格式；demo 中 PDF 为离线真实生成'
  '（canvas 渲染中文 → 图片式 PDF），点击即可下载可打开的文件。', )
bullet('产品后端对应：扫描级报告接口 /api/ai/report/<scan_id>/preview|export，docx 用 python-docx/最小 OOXML，'
  'PDF 用 reportlab（Python 版）或 freetype 图片式（Go 版）。', )
h2('4.3 扫描任务')
p('扫描任务页展示目标、配置、进度、风险评分与各阶段状态。内置五种扫描配置：')
table(['配置', '阶段', '适用场景'], [
    ['快速侦察', '主机发现 + 端口扫描', '摸底排查（不含漏洞扫描）'],
    ['全面渗透', '发现/端口/枚举/漏洞/Web/AI/报告', '完整评估（默认）'],
    ['激进模式', '全面渗透 + 弱口令爆破', '深度测试'],
    ['隐匿模式', '发现/端口/枚举/漏洞/报告（低速）', '规避 IDS'],
    ['Web 应用审计', '端口/枚举/Web/漏洞/AI/报告', 'Web 资产专项'],
], widths=[3.5, 7, 5.5])
bullet('v3.12 执行覆盖率门槛：含工具阶段却 0 工具实际执行时，扫描状态置 failed 并提示先走「工具巡检」修复；'
  '存在跳过/警告时状态为 completed_with_warnings，日志弹窗可逐条核对工具调用证据。', )
h2('4.4 漏洞管理')
p('漏洞卡片展示 CVE 编号、CVSS 评分、严重度徽标、受影响主机/端口与状态（已检测/已确认/已验证利用/已修复）。'
  '演示样本覆盖 SMB 远程代码执行、Log4Shell JNDI 注入、OpenSSL 信息泄露等经典漏洞，每条附修复建议。')
h2('4.5 攻击链')
p('攻击链把离散漏洞串联成「边界突破 → 内网横向 → 域控沦陷」的攻击路径，每步记录动作、目标、结果与时间戳；'
  '支持图谱视图（步骤节点与派生边）与 AI 分析（评估风险并给出改进建议）。演示链：VPN 入口（CVE-2024-21762）→ '
  '内网 SMB 未修补主机 → EternalBlue 传播至域控制器。')
h2('4.6 资产管理')
p('资产台账统一管理 IP/域名，字段包括属主、业务、风险等级、扫描覆盖次数与关联漏洞；支持导入导出、去重合并与'
  '「关联漏洞/扫描」操作。演示资产 4 条（核心交易系统、电商平台、远程办公、门户网站）。')
h2('4.7 组件管理')
p('组件层是资产与漏洞的中间层（v3.6）：扫描服务指纹自动提取组件（名称/版本/主机/端口），组件可关联漏洞，'
  '形成「资产 → 组件 → 漏洞」的血缘，支撑暴露面精准分析。')

# ===== 五、工具巡检 =====
h1('五、工具巡检（一级模块）')
p('工具巡检对 Kali 工具链做健康检查：内置 13 种工具定义（nmap、masscan、nikto、hydra、enum4linux、whatweb、'
  'gobuster、smbclient、nuclei、subfinder、ffuf、sqlmap、curl），逐项探测可用性与版本。')
bullet('巡检结果：工具总数/可用/缺失/健康度统计卡 + 明细表（状态徽标、版本、修复动作）。', )
bullet('缺失修复：单工具「修复」返回 apt/go 安装命令（root 自动安装，非 root 返回手工命令）；'
  '「自动修复全部缺失」（v3.13）批量执行并输出修复报告。', )
bullet('与扫描引擎联动：扫描启动时的工具检测、v3.12 的 failed 门槛提示均以本模块为修复入口。', )

# ===== 六、源码审计 =====
h1('六、源码审计（自然语言驱动）')
p('源码审计模块把「自然语言审计需求」翻译为可执行扫描计划（移植 ocr-agent 编排模式）：')
bullet('意图解析：输入如「重点审计用户模块的越权与 SQL 注入」→ AI 生成计划（任务拆分、路径、审计背景、排除模式）。', )
bullet('人工确认：计划预览页展示拆分理由与任务清单，确认后启动异步审计作业。', )
bullet('可视化：作业实时轮询——KPI 统计（发现总数/严重度分布）、发现表（严重度/类别/文件:行/修复建议）、'
  '执行日志流、历史作业列表。', )
bullet('执行引擎：产品后端优先调用 OpenCodeReview CLI（真实 AI 审计），未安装时使用内置演示引擎'
  '（8 类漏洞模板按需求关键词映射），保证离线全流程可演示。', )

# ===== 七、智能体管理 =====
h1('七、智能体管理（AI 编排）')
h2('7.1 命名智能体')
p('内置四个命名智能体，各绑定职责、系统提示词、模型与工具白名单：')
table(['智能体', '职责', '默认工具白名单'], [
    ['侦察智能体', '信息收集', 'nmap / masscan / subfinder / whatweb / gobuster / ffuf'],
    ['分析智能体', '漏洞分析', 'nuclei / nikto / sqlmap / enum4linux / smbclient'],
    ['利用智能体', '攻击验证', 'hydra / sqlmap / curl'],
    ['报告智能体', '报告生成', '无（纯分析，五段式报告规范）'],
], widths=[4, 3.5, 8.5])
bullet('报告智能体提示词规范（v3.11）：授权前置裁决（不质疑/不核实/不反问）、禁止武器化细节、'
  '五段式输出（Executive Summary / Findings & Evidence / Timeline & Process / Remediation Roadmap / Appendix）、'
  '边渗透边记录（确认认知即落库、验证漏洞即记录，无工具时给「待落库」条目）。', )
bullet('自定义智能体：支持新建/编辑/启停/删除（内置可禁不可删），数据持久化。', )
h2('7.2 智能体运行与编排中心')
bullet('单智能体运行：输入目标/任务描述，智能体按其职责提示词与工具白名单自主执行（白名单外工具不可用；'
  '报告智能体为纯分析），工具调用结果与结论实时回显并写入执行记录。', )
bullet('编排中心：选择参与智能体 + 编排模式（单智能体/深度/计划-执行/监督），监督模式按角色分工并行分析并汇总。', )
bullet('执行记录：单跑与编排的摘要、工具调用次数、状态与时间持久化展示（最近 100 条）。', )

# ===== 八、知识与技能 =====
h1('八、知识与技能')
h2('8.1 知识库')
p('沉淀漏洞利用与修复知识：标题、内容、标签与分类（如「Log4Shell 应急手册」「EternalBlue 检测与修复」），'
  '支持全文关键词搜索。')
h2('8.2 技能包')
p('把可复用的攻击流程封装为技能：名称、描述、所需工具与步骤命令（如端口扫描技能）。执行受审批管控——'
  '审批模式开启时，技能执行先生成人机协同审批单。')
h2('8.3 任务管理')
p('安全整改与运营任务台账：标题、优先级（高/中/低）、状态（待处理/进行中/已完成）与截止日期，'
  '支持新增与状态更新。')

# ===== 九、分析报告 =====
h1('九、分析报告（AI 与台账）')
h2('9.1 AI 分析')
p('AI 引擎对漏洞、攻击链、目标做智能分析（demo 为模拟模式，产品可接 LLM 供应商）。支持四种编排模式'
  '（单智能体/深度/计划-执行/监督），结果含分析文本、阶段计划或专家分工汇总。')
h2('9.2 Token 用量')
p('按「单个任务 / 单次对话」维度统计 AI 调用输入/输出 Token（非全局汇总），可下钻单条明细，'
  '支持成本管控与预算告警的数据基础。')
h2('9.3 审计日志')
p('全平台操作留痕：登录、创建、审批、执行、设置变更等事件按时间倒序展示，支撑合规追溯。')
h2('9.4 扫描历史')
p('历史扫描列表：目标、配置、主机/漏洞数、风险分、状态（含 v3.12 的「完成(有警告)」与「失败」语义），'
  '支持一键生成报告与日志弹窗（展示实际执行工具、跳过阶段、警告数与完整日志）。')

# ===== 十、系统治理 =====
h1('十、系统治理')
h2('10.1 通知与机器人接入')
p('通知中心支持站内消息；机器人接入支持钉钉/飞书/企业微信/Slack/Telegram/通用 Webhook 六类通道，'
  '含通道测试与消息投递（内置 Webhook URL 校验与 SSRF 防护）。')
h2('10.2 审批中心（人机协同）')
p('高危操作（终端命令执行、技能包执行、C2 指令下发、Payload 生成、WebShell 执行）在审批模式下生成审批单，'
  '由管理员通过/驳回，全程留痕；支持 admin 免审批开关。')
h2('10.3 用户与角色')
p('用户管理（创建/删除、最近登录、状态）与角色权限面板（v3.11 起支持自定义角色 + 18 项权限组合，'
  '内置角色保护、被引用角色禁删）。')
h2('10.4 系统设置与功能收敛')
p('系统设置页集中管理：扫描配置（并发/超时/默认配置）、AI 引擎配置（模型/编排模式/LLM 供应商）、'
  '安全治理开关（登录保护/审批模式/admin 免审批/SQLite 持久化信息）与平台信息。')
p('功能收敛策略（v3.10/v3.13）：C2 框架、WebShell、终端三个高危模块默认隐藏（侧边栏不渲染入口、'
  '后端路由返回 403），确需使用时由管理员在系统设置显式开启——兼顾能力完整性与默认安全。')

# ===== 十一、演示数据附录 =====
h1('十一、演示数据附录')
table(['模块', '演示数据'], [
    ['漏洞', 'MS17-010（9.8）/ Log4Shell（10.0）/ SMBGhost（10.0）/ FortiOS SSL VPN（9.8）/ Heartbleed（7.5）'],
    ['资产', '核心交易系统、电商平台、远程办公（vpn.example.com）、门户网站'],
    ['攻击链', 'VPN 入口横向移动链（3 步骤：边界突破→内网发现→域控沦陷）'],
    ['智能体', '侦察 / 分析 / 利用 / 报告（内置 4 个 + 自定义示例）'],
    ['工具', '13 项工具定义；demo 默认 2 项缺失（subfinder/sqlmap）用于演示修复流程'],
    ['报告', '五段式报告样本（执行摘要/统计/发现/优先级/AI 分析）'],
    ['审计发现', '6 类样例（SQL 注入/越权/存储型 XSS/硬编码密钥/敏感日志/通用质量）'],
], widths=[3, 13])
p('')
p('—— 全文完 ——', bold=True, color=GRAY)

out = sys.argv[1] if len(sys.argv) > 1 else 'LinkSec_AutoTest_AI_功能介绍.docx'
doc.save(out)
print('WROTE', out)
