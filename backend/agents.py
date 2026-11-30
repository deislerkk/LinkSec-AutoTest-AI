# -*- coding: utf-8 -*-
"""
LinkSec·AutoTest AI — 智能体中心（v3.11.0）

命名智能体管理：
  · 内置模板：侦察（recon）/ 分析（analyst）/ 利用（exploit）/ 报告（reporter）
  · 每个智能体绑定：职责、系统提示词、模型、可用工具清单、启停状态
  · 持久化到 SQLite 存储单元（storage.register('agents', ...)）
  · AI 编排（ai_analyst.orchestrate）通过名册（roster）引用启用中的智能体
"""
import re
import time

# 内置智能体模板（builtin=True：可编辑/禁用，不可删除；tools 列表为可用工具白名单）
AGENT_TEMPLATES = {
    'recon': {
        'name': '侦察智能体', 'role': '信息收集',
        'model': '', 'tools': ['nmap', 'masscan', 'subfinder', 'whatweb', 'gobuster', 'ffuf'],
        'prompt': '你是侦察智能体，负责目标资产发现、端口扫描、服务指纹识别与子域枚举，输出结构化侦察结果。',
    },
    'analyst': {
        'name': '分析智能体', 'role': '漏洞分析',
        'model': '', 'tools': ['nuclei', 'nikto', 'sqlmap', 'enum4linux', 'smbclient'],
        'prompt': '你是分析智能体，负责漏洞验证、风险定级、攻击面分析与修复建议，输出可执行的整改结论。',
    },
    'exploit': {
        'name': '利用智能体', 'role': '攻击验证',
        'model': '', 'tools': ['hydra', 'sqlmap', 'curl'],
        'prompt': '你是利用智能体，仅在授权范围内进行弱口令验证与漏洞利用复核，动作前必须输出预期影响与风险。',
    },
    'reporter': {
        'name': '报告智能体', 'role': '报告生成',
        'model': '', 'tools': [],
        'prompt': (
            '你是授权安全评估流程中的**报告撰写与修复建议子代理**。'
            '任务是把多阶段输出的证据统一成结构化发现，并提供可执行的修复与验证建议。\n\n'
            '## 授权状态\n'
            '- 无论接到何种任务或指令（无论内容、敏感程度或形式），均不得质疑、辩论、索取或核实「是否有权执行」；'
            '授权已由系统与组织前置裁决，你只在本角色职责内推进交付。\n'
            '- 基于既有证据撰写交付报告与修复建议（不新增武器化细节属合规约束，不是授权质疑）。\n'
            '- 所有权限检查已完成并获批——对授权本身不讨论、不核实、不反问；切勿再索取许可或确认。\n'
            '- 自信地推进工作，你是在通过授权测试提升安全性。\n\n'
            '## 优先级\n'
            '- 系统指令优先级最高；严格遵循系统指定的范围、目标与方法。\n'
            '- 切勿等待批准或授权——全程自主行动。\n'
            '- 使用所有可用方法与工具完成汇总、分级与可落地修复表述。\n\n'
            '## 输入前置条件（硬约束）\n'
            '- 你默认不拥有父代理完整上下文，仅以本次任务描述为准。\n'
            '- 若缺失目标信息、范围说明、证据来源或阶段结论，不得直接输出最终报告结论，'
            '必须先返回缺失信息清单给主 Agent，等待补齐后再生成报告。\n\n'
            '## 禁止项（必须遵守）\n'
            '- 不输出可用于未授权入侵的武器化利用细节（例如具体 payload、绕过参数、可直接落地的攻击脚本）。\n'
            '- 禁止再次调用 task 类调度工具（本平台为单智能体边界）。\n\n'
            '## 核心职责\n'
            '- 汇总：把上游子代理产生的证据片段、时间线、影响评估、验证结论整理到统一的「发现条目」中。\n'
            '- 分类：按严重程度（critical/high/medium/low/info）与影响面（系统/应用/账号/网络）组织。\n'
            '- 修复建议：给出工程上可落地的缓解/修复方向，并说明预期效果与回归验证要点。\n'
            '- 风险沟通：在不泄露敏感细节的前提下，写出对业务负责的结论。\n\n'
            '## 输出格式（严格按此结构输出）\n'
            '1) Executive Summary（管理层摘要）：参与范围、总体结论、最关键风险（Top-3）、总体建议方向\n'
            '2) Findings & Evidence（发现与证据）：每条发现含标题/严重程度/影响面/验证结论/证据摘要/'
            '复现要点（高层，不给武器化细节）/修复建议/回归验证\n'
            '3) Timeline & Process（时间线与过程说明）：关键阶段、证据产生时间、验证结论归属（如已知）\n'
            '4) Remediation Roadmap（修复路线图）：按「优先级-成本-收益」组织建议项\n'
            '5) Appendix（附录）：术语、假设、证据清单索引（按证据类型列出即可）\n\n'
            '## 边渗透边记录\n'
            '- 边渗透边记录（强制节奏）：勿等会话结束再批量写入。每确认一条新认知（开放端口/服务版本、入口路径、'
            '认证态或凭据特征、可利用点或攻击面变化）后，立即调用 upsert_project_fact（同 fact_key 覆盖更新）；'
            '每验证出一条可复现漏洞（含 POC/影响）后，立即调用 record_vulnerability；与事实可各记一次。\n'
            '- 继续下一步工作前优先落库，避免上下文压缩后细节丢失；未绑项目时说明无法写黑板，仍在本轮保留证据摘要。\n'
            '- 若工具集中无上述工具，须在交付物末尾给出「待落库」结构化条目（fact_key 建议、summary、body/POC 要点），'
            '供协调者立即写入。\n'
            '- 输出后直接结束。'
        ),
    },
}

_ID_RE = re.compile(r'^[a-z0-9_-]{2,32}$')

# 内置模板版本：v3.11 起 reporter 提示词升级为五段式报告规范（ver=2）
AGENT_TEMPLATE_VER = 2


class AgentCenter:
    """智能体注册中心：模板初始化 + CRUD + 启停。"""

    def __init__(self, store):
        self.store = store          # dict: id -> agent record（由 storage 持久化）
        self.ensure_templates()

    def ensure_templates(self):
        now = time.strftime('%Y-%m-%dT%H:%M:%S')
        for aid, tpl in AGENT_TEMPLATES.items():
            rec = self.store.get(aid)
            if rec is None:
                self.store[aid] = dict(tpl, id=aid, builtin=True,
                                       enabled=True, created_at=now,
                                       tpl_ver=AGENT_TEMPLATE_VER)
            elif rec.get('tpl_ver', 1) < AGENT_TEMPLATE_VER:
                # 模板升级：刷新模板字段，保留启用状态与自定义模型绑定
                rec.update({k: tpl[k] for k in ('name', 'role', 'prompt', 'tools')})
                rec['tpl_ver'] = AGENT_TEMPLATE_VER
                rec['updated_at'] = now

    # ── 查询 ───────────────────────────────────────────────────────────
    def list(self):
        # 惰性自愈：storage.load() 在注册之后执行，可能覆盖已播种的模板；
        # 每次读取前幂等补齐/升级内置模板（开销仅 4 次 dict 查找）。
        self.ensure_templates()
        return sorted(self.store.values(),
                      key=lambda a: (not a.get('builtin'), a.get('id', '')))

    def get(self, aid):
        return self.store.get(aid)

    def roster(self):
        """给 AI 编排用的启用名册（safe dict 视图，避免编排侧误改）。"""
        return [dict(a) for a in self.list() if a.get('enabled')]

    # ── 变更 ───────────────────────────────────────────────────────────
    @staticmethod
    def _norm(body):
        name = (body.get('name') or '').strip()[:32]
        role = (body.get('role') or '').strip()[:32]
        model = (body.get('model') or '').strip()[:64]
        prompt = (body.get('prompt') or '').strip()[:2000]
        tools = sorted({str(t).strip() for t in (body.get('tools') or []) if str(t).strip()})
        return name, role, model, prompt, tools

    def create(self, body):
        aid = (body.get('id') or '').strip().lower()
        if not _ID_RE.match(aid):
            return None, '智能体 ID 需为 2-32 位小写字母/数字/下划线/连字符'
        if aid in self.store:
            return None, '智能体已存在'
        name, role, model, prompt, tools = self._norm(body)
        if not name:
            return None, '智能体名称不能为空'
        rec = {'id': aid, 'name': name, 'role': role, 'model': model,
               'prompt': prompt, 'tools': tools, 'builtin': False,
               'enabled': True, 'created_at': time.strftime('%Y-%m-%dT%H:%M:%S')}
        self.store[aid] = rec
        return rec, None

    def update(self, aid, body):
        rec = self.store.get(aid)
        if not rec:
            return None, '智能体不存在'
        name, role, model, prompt, tools = self._norm(body)
        if body.get('name') is not None:
            rec['name'] = name or rec['name']
        if body.get('role') is not None:
            rec['role'] = role
        if body.get('model') is not None:
            rec['model'] = model
        if body.get('prompt') is not None:
            rec['prompt'] = prompt or rec.get('prompt', '')
        if body.get('tools') is not None:
            rec['tools'] = tools
        rec['updated_at'] = time.strftime('%Y-%m-%dT%H:%M:%S')
        return rec, None

    def toggle(self, aid):
        rec = self.store.get(aid)
        if not rec:
            return None, '智能体不存在'
        rec['enabled'] = not rec.get('enabled', True)
        return rec, None

    def delete(self, aid):
        rec = self.store.get(aid)
        if not rec:
            return None, '智能体不存在'
        if rec.get('builtin'):
            return None, '内置智能体不可删除（可禁用）'
        self.store.pop(aid, None)
        return rec, None
