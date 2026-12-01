"""
LinkSec·AutoTest AI — AI 分析模块
通过 LLM Provider 抽象层（llm_providers.py）对接多种大模型供应商
（Anthropic / GLM / DeepSeek / Kimi / OpenAI 兼容），无配置时使用模拟模式。
"""

import json
import os
import re
import time
import urllib.request
from datetime import datetime
from token_usage import estimate_tokens
from llm_providers import resolve_config, LLMProvider


SYSTEM_PROMPT = """你是 LinkSec·AutoTest AI 平台的核心安全分析引擎。
你的职责是：
1. 分析渗透测试发现的漏洞，评估风险等级和利用可行性
2. 识别漏洞之间的关联关系和潜在攻击链
3. 提供详细的修复建议和优先级排序
4. 生成专业的渗透测试报告

请以简洁、专业的中文回答，重点突出安全风险和实际影响。
对于 CVE 漏洞，请结合具体目标环境分析实际威胁。"""


AGENT_SYSTEM_PROMPT = """你是 LinkSec·AutoTest AI 平台的自主安全测试智能体。
你可以通过工具调用（function calling）驱动平台扫描引擎完成任务：
- 需要扫描目标时调用 nmap_scan（可多次、换不同 profile）
- 需要查看已有资产时调用 list_assets
- 需要读取扫描结果时调用 get_scan
- 需要生成报告时调用 create_report
优先用工具获取真实数据，再基于数据给出分析结论。以简洁专业的中文回答。"""

AGENT_TOOLS_SCHEMA = [
    {
        'name': 'nmap_scan',
        'description': '对目标执行扫描（真实调用平台扫描引擎），返回主机与漏洞摘要',
        'input_schema': {
            'type': 'object',
            'properties': {
                'target': {'type': 'string', 'description': '目标 IP / CIDR / 域名'},
                'profile': {'type': 'string', 'enum': ['quick_recon', 'full_pentest', 'stealth', 'web_app_audit'],
                            'description': '扫描配置，默认 quick_recon'},
            },
            'required': ['target'],
        },
    },
    {
        'name': 'list_assets',
        'description': '列出平台资产台账（域名/IP/端口/服务，含扫描覆盖与漏洞关联数）',
        'input_schema': {'type': 'object', 'properties': {}},
    },
    {
        'name': 'get_scan',
        'description': '读取指定扫描任务的详情（阶段状态、主机、漏洞、风险评分）',
        'input_schema': {
            'type': 'object',
            'properties': {'scan_id': {'type': 'string', 'description': '扫描任务 ID'}},
            'required': ['scan_id'],
        },
    },
    {
        'name': 'create_report',
        'description': '为指定扫描任务生成渗透测试报告',
        'input_schema': {
            'type': 'object',
            'properties': {'scan_id': {'type': 'string'}},
            'required': ['scan_id'],
        },
    },
    # v4.2.0：边渗透边记录工具（确认认知立即落库，验证漏洞立即记录）
    {
        'name': 'upsert_project_fact',
        'description': '把一条已确认的认知写入项目事实黑板（同 fact_key 覆盖更新）。'
                       '每确认一条新认知（开放端口/服务版本/入口路径/认证态/可利用点）立即调用，勿等收尾批量写',
        'input_schema': {
            'type': 'object',
            'properties': {
                'fact_key': {'type': 'string', 'description': '事实键（如 host-192.168.10.11-port-445）'},
                'category': {'type': 'string', 'enum': ['target', 'auth', 'infra', 'business', 'finding', 'chain', 'poc'],
                             'description': '事实分类'},
                'summary': {'type': 'string', 'description': '一句话摘要'},
                'body': {'type': 'string', 'description': '证据正文（入口→步骤→现象→关联），必须基于已观察事实，禁止假设'},
            },
            'required': ['fact_key', 'category', 'summary', 'body'],
        },
    },
    {
        'name': 'record_vulnerability',
        'description': '记录一条已复现验证的漏洞（含 POC/影响/修复建议）。仅用于已实际验证的漏洞',
        'input_schema': {
            'type': 'object',
            'properties': {
                'name': {'type': 'string', 'description': '漏洞名称'},
                'severity': {'type': 'string', 'enum': ['critical', 'high', 'medium', 'low', 'info']},
                'target': {'type': 'string', 'description': '受影响目标（IP/域名/URL）'},
                'poc': {'type': 'string', 'description': '复现要点（高层描述，不输出武器化细节）'},
                'impact': {'type': 'string', 'description': '影响说明'},
                'remediation': {'type': 'string', 'description': '修复建议'},
            },
            'required': ['name', 'severity', 'target', 'poc', 'impact', 'remediation'],
        },
    },
    {
        'name': 'get_facts',
        'description': '读取项目事实黑板（跨会话沉淀的认知）',
        'input_schema': {
            'type': 'object',
            'properties': {'category': {'type': 'string', 'description': '按分类过滤（可选）'}},
        },
    },
]
class AIAnalyst:
    def __init__(self):
        self._settings_getter = None
        self._provider_obj = None
        self._provider_cfg = None
        self._agents_getter = None
        # v4.3.0（M2）：外部 MCP 工具缓存（TTL 60s）
        self._ext_tools_cache = []
        self._ext_tools_ts = 0.0

    def bind_settings(self, getter):
        """绑定系统设置读取器，使 /api/settings 的 llm_* 配置即时生效。"""
        self._settings_getter = getter

    def bind_agents(self, getter):
        """v3.11：绑定智能体名册 getter（AgentCenter.roster，仅启用中的智能体）。"""
        self._agents_getter = getter

    def _roster(self):
        try:
            roster = self._agents_getter() if self._agents_getter else []
            return [a for a in roster if a.get('enabled')]
        except Exception:
            return []

    def _provider(self):
        """按当前配置懒构建 Provider；配置未变则复用；mock/无 Key 返回 None。"""
        settings = self._settings_getter() if self._settings_getter else None
        cfg = resolve_config(settings)
        if cfg['provider'] == 'mock' or not cfg.get('api_key'):
            self._provider_obj = None
            return None
        if cfg != self._provider_cfg:
            self._provider_obj = LLMProvider(cfg)
            self._provider_cfg = cfg
        return self._provider_obj

    def _model_name(self):
        return (self._provider_cfg or {}).get('model', 'mock')

    def analyze(self, prompt: str, context: dict = None) -> dict:
        """
        分析漏洞或攻击链
        如未配置 LLM 供应商/API Key，返回模拟分析结果
        """
        if self._provider():
            return self._real_analyze(prompt, context)
        return self._mock_analyze(prompt, context)

    def generate_report(self, scan: dict) -> dict:
        """生成渗透测试报告"""
        if self._provider():
            return self._real_report(scan)
        return self._mock_report(scan)

    # ─── 多智能体编排（多智能体编排：single/deep/plan-execute/supervisor）───

    def orchestrate(self, goal: str, mode: str = 'single', roster: list = None) -> dict:
        """按编排模式对目标进行智能分析。

        single        单智能体：直接分析
        deep          深度模式：分析 + 自省复核补充
        plan-execute  计划-执行：先生成阶段计划，再逐阶段产出结果
        supervisor    监督模式：拆分为多个专家视角并行分析后汇总
        roster        v3.13：可选指定参与智能体（缺省用启用名册）
        """
        mode = mode or 'single'
        if mode not in ('single', 'deep', 'plan-execute', 'supervisor'):
            mode = 'single'
        if roster is None:
            roster = self._roster()
        if self._provider():
            result = self._real_orchestrate(goal, mode, roster)
        else:
            result = self._mock_orchestrate(goal, mode, roster)
        # v3.11：结果附带启用的智能体名册，前端展示编排参与方
        result['agents'] = [a.get('name', '') for a in roster]
        return result

    def _real_orchestrate(self, goal: str, mode: str, roster: list = None) -> dict:
        usage_log = []
        provider = self._provider()

        def call(prompt, max_tokens=1024):
            try:
                text, usage = provider.chat(SYSTEM_PROMPT, prompt, max_tokens=max_tokens)
                usage_log.append((usage.get('prompt_tokens', 0), usage.get('completion_tokens', 0)))
                return text
            except Exception:
                return '（AI 调用失败）'

        result = {'success': True, 'mode': mode, 'goal': goal,
                  'timestamp': datetime.now().isoformat()}
        if mode == 'single':
            result['analysis'] = call(goal)
        elif mode == 'deep':
            first = call(goal)
            second = call(f'请审阅以下初步分析，指出遗漏的风险点与不足，并给出补充：\n\n{first}')
            result['analysis'] = first
            result['review'] = second
        elif mode == 'plan-execute':
            plan_txt = call(f'请将以下目标拆解为 4-6 个可执行阶段（仅输出阶段清单）：\n{goal}')
            stages = [s.strip(' -•1234567890.') for s in plan_txt.splitlines() if s.strip()][:6]
            result['plan'] = stages
            result['steps'] = [{'stage': s, 'result': call(f'执行阶段：{s}\n总体目标：{goal}')}
                               for s in stages]
        else:  # supervisor
            # v3.11：优先用启用中的命名智能体作为专家视角，无则回退内置专家
            if roster:
                experts = [f"{a.get('name')}（{a.get('role') or '专家'}）" for a in roster[:6]]
            else:
                experts = ['外网攻击面分析', 'Web 应用安全', '内网横向移动', '修复与加固']
            parts = [{'expert': e, 'output': call(f'你作为{e}专家，分析目标：{goal}')}
                     for e in experts]
            summary = call('请汇总以下多位专家分析，形成统一结论：\n\n'
                           + '\n\n'.join(f'【{p["expert"]}】\n{p["output"]}' for p in parts))
            result['parts'] = parts
            result['summary'] = summary
        pt = sum(u[0] for u in usage_log)
        ct = sum(u[1] for u in usage_log)
        result['usage'] = {'prompt_tokens': pt, 'completion_tokens': ct,
                           'total_tokens': pt + ct, 'estimated': False,
                           'calls': len(usage_log)}
        return result

    def _mock_orchestrate(self, goal: str, mode: str, roster: list = None) -> dict:
        result = {'success': True, 'mode': mode, 'goal': goal,
                  'model': 'mock (配置 ANTHROPIC_API_KEY 启用真实 AI)',
                  'timestamp': datetime.now().isoformat()}
        if mode == 'single':
            result['analysis'] = self._mock_analyze(goal, {}).get('analysis', '')
        elif mode == 'deep':
            result['analysis'] = self._mock_analyze(goal, {}).get('analysis', '')
            result['review'] = ('**深度复核**\n\n初步分析覆盖了主要风险，但建议补充：\n'
                                '1. 供应链与第三方组件风险未纳入评估\n'
                                '2. 需结合资产台账核对遗漏的暴露面\n'
                                '3. 建议增加渗透前后对比指标，便于量化修复效果')
        elif mode == 'plan-execute':
            result['plan'] = ['信息收集与资产测绘', '端口与服务扫描', 'Web 应用审计',
                              '漏洞验证与利用', '横向移动与权限评估', '报告与修复建议']
            result['steps'] = [
                {'stage': s, 'result': self._mock_analyze(
                    f'执行阶段 {s}，目标 {goal}', {}).get('analysis', '').split('\n\n')[0]}
                for s in result['plan']
            ]
        else:  # supervisor
            # v3.11：优先用启用中的命名智能体作为专家视角
            if roster:
                parts = [{'expert': f"{a.get('name')}（{a.get('role') or '专家'}）",
                          'output': self._mock_analyze(
                              f'你作为{a.get("name")}（{a.get("role")}）分析目标 {goal}',
                              {}).get('analysis', '').split('\n\n')[0]}
                         for a in roster[:4]]
            else:
                parts = [
                {'expert': '外网攻击面分析',
                 'output': f'对 {goal} 的外网暴露面分析：建议优先排查 VPN 网关与边界设备的已知 CVE，'
                           '结合资产测绘确认暴露端口收敛情况。'},
                {'expert': 'Web 应用安全',
                 'output': '建议对 Web 资产开展 OWASP Top10 专项审计，重点关注注入类与反序列化漏洞，'
                          '并对登录入口实施爆破防护。'},
                {'expert': '内网横向移动',
                 'output': '内网侧应重点检测 SMB/AD 相关漏洞（如 EternalBlue、SMBGhost），'
                          '并评估域控到普通主机的访问控制强度。'},
                {'expert': '修复与加固',
                 'output': '按 CVSS 与业务影响排序修复：P0 立即打补丁/下线，P1 一周内修复，'
                          'P2 纳入下月维护窗口；同步部署微隔离策略。'},
                ]
            result['parts'] = parts
            result['summary'] = ('**监督汇总**\n\n综合专家意见：目标存在边界设备与内网双高风险面，'
                                 '建议优先处置 VPN/边界 CVE 与 SMB 类漏洞，按 P0/P1/P2 分级推进修复，'
                                 '并通过微隔离切断横向移动路径。')
        # 估算用量：输入 = goal，输出 = 各结果文本之和
        out_text = json.dumps({k: v for k, v in result.items()
                               if k in ('analysis', 'review', 'plan', 'steps', 'parts', 'summary')},
                              ensure_ascii=False)
        pt = estimate_tokens(goal)
        ct = estimate_tokens(out_text)
        result['usage'] = {'prompt_tokens': pt, 'completion_tokens': ct,
                           'total_tokens': pt + ct, 'estimated': True}
        return result

    # ─── Agent 工具调用循环（v3.5：AI 通过 function calling 驱动平台工具）─────

    def agent_run(self, goal, tool_executor, max_iters=8, system=None, conversation_id=None):
        """自主智能体循环：AI 决策 → 调用平台工具 → 读取结果 → 继续，直至给出结论。

        tool_executor: {tool_name: callable(**params) -> str}
        真实 AI 模式：Claude function calling（tools 协议）
        模拟模式：内置决策序列，仍真实调用 tool_executor（可离线演示）
        system: 自定义系统提示词（v3.13：命名智能体的职责/边界），缺省用 AGENT_SYSTEM_PROMPT
        """
        # v4.2.0：目标完整性校验——缺少可执行目标（IP/CIDR/域名/URL）时拒绝执行
        if not re.search(r'(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?|[a-zA-Z0-9.-]+\.(?:com|cn|net|org|local|lan|example|io|dev)|https?://\S+)', goal or ''):
            return {'success': False, 'iterations': 0, 'tool_calls': [],
                    'analysis': '', 'error': '目标完整性校验失败：任务缺少可执行目标（IP/CIDR/域名/URL），已停止执行'}
        system = system or AGENT_SYSTEM_PROMPT
        if self._provider():
            return self._real_agent(goal, tool_executor, max_iters, system, conversation_id)
        return self._mock_agent(goal, tool_executor)

    def _external_tools(self):
        """v4.3.0（M2）：从 Go 后端拉取已启用 MCP 工具（OpenAI function schema，TTL 60s）。
        无内部令牌或 Go 后端不可达时返回空（行为与 v4.2.0 一致）。"""
        now = time.time()
        if self._ext_tools_cache and now - self._ext_tools_ts < 60:
            return self._ext_tools_cache
        self._ext_tools_ts = now
        self._ext_tools_cache = []
        token = os.environ.get('LINKSEC_INTERNAL_TOKEN', '')
        if not token:
            return self._ext_tools_cache
        go_url = os.environ.get('LINKSEC_GO_URL', 'http://127.0.0.1:15001')
        try:
            req = urllib.request.Request(go_url.rstrip('/') + '/api/tools',
                                         headers={'X-LinkSec-Internal': token})
            with urllib.request.urlopen(req, timeout=3) as resp:
                data = json.loads(resp.read().decode('utf-8'))
            for t in data.get('external', []):
                self._ext_tools_cache.append({
                    'name': t.get('name'),
                    'description': t.get('description', ''),
                    'input_schema': t.get('parameters',
                                          {'type': 'object', 'properties': {}}),
                })
        except Exception as e:
            print(f'[ai_analyst] 外部 MCP 工具拉取失败（回退内部白名单）：{e}')
        return self._ext_tools_cache

    def _call_external_tool(self, name, params, conversation_id):
        """v4.3.0（M2）：外部 MCP 工具经 Go 后端 POST /api/tools/call 统一转发。"""
        go_url = os.environ.get('LINKSEC_GO_URL', 'http://127.0.0.1:15001')
        token = os.environ.get('LINKSEC_INTERNAL_TOKEN', '')
        payload = json.dumps({'name': name, 'args': params or {},
                              'conversation_id': conversation_id or ''}).encode('utf-8')
        req = urllib.request.Request(go_url.rstrip('/') + '/api/tools/call', data=payload,
                                     headers={'Content-Type': 'application/json',
                                              'X-LinkSec-Internal': token})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.loads(resp.read().decode('utf-8'))
        except Exception as e:
            return {'content': '', 'is_error': True,
                    'meta': {'gated': False, 'gate_reason': '',
                             'error': f'外部工具调用失败：{e}'}}

    def _run_tool(self, tool_executor, name, params):
        try:
            fn = tool_executor.get(name)
            if not fn:
                return f'工具 {name} 未注册'
            return str(fn(**params))[:2000]
        except Exception as e:
            return f'工具执行异常：{type(e).__name__}'

    def _real_agent(self, goal, tool_executor, max_iters, system=AGENT_SYSTEM_PROMPT, conversation_id=None):
        provider = self._provider()
        messages = [provider.user_msg(goal)]
        calls = []
        pt = ct = 0
        # v4.3.0（M2）：内部硬编码白名单 + 动态追加外部 MCP 工具 schema
        schemas = list(AGENT_TOOLS_SCHEMA) + self._external_tools()
        external_names = {t['name'] for t in self._external_tools()}
        try:
            for i in range(max_iters):
                text, blocks, stop, usage = provider.chat_tools(
                    system, messages, schemas, max_tokens=1024)
                pt += usage.get('prompt_tokens', 0)
                ct += usage.get('completion_tokens', 0)
                messages.append(provider.assistant_msg(text, blocks))
                if stop == 'tool_use' and blocks:
                    for block in blocks:
                        name = block['name']
                        # v4.3.0（M3）：mcp__* 名称一律经 Go 网关转发 —— 已启用工具直接执行，
                        # 未启用/未放行工具由 Go 侧确定性门控拒绝并返回门控原因（防御幻觉调用）。
                        if name in external_names or name.startswith('mcp__'):
                            d = self._call_external_tool(name, block['input'], conversation_id)
                            meta = d.get('meta') or {}
                            result = (d.get('content') or d.get('error') or '')[:2000]
                            if meta.get('gated'):
                                result = f"[门控拒绝] {meta.get('gate_reason', '')}（调用未执行）"
                            calls.append({'tool': name, 'params': block['input'],
                                          'result': result[:300], 'external': True,
                                          'server': meta.get('server'),
                                          'tool_name': meta.get('tool'),
                                          'args_summary': meta.get('args_summary'),
                                          'result_summary': meta.get('result_summary'),
                                          'elapsed_ms': meta.get('elapsed_ms'),
                                          'gated': meta.get('gated'),
                                          'gate_reason': meta.get('gate_reason')})
                            messages.append(provider.tool_result_msg(block['id'], result))
                        else:
                            result = self._run_tool(tool_executor, name, block['input'])
                            calls.append({'tool': name, 'params': block['input'],
                                          'result': result[:300]})
                            messages.append(provider.tool_result_msg(block['id'], result))
                    continue
                return {'success': True, 'iterations': i + 1, 'tool_calls': calls,
                        'analysis': text,
                        'usage': {'prompt_tokens': pt, 'completion_tokens': ct,
                                  'total_tokens': pt + ct, 'estimated': False}}
            return {'success': True, 'iterations': max_iters, 'tool_calls': calls,
                    'analysis': '达到最大迭代次数，任务未完全收敛。',
                    'usage': {'prompt_tokens': pt, 'completion_tokens': ct,
                              'total_tokens': pt + ct, 'estimated': False}}
        except Exception as e:
            return {'success': False, 'error': f'Agent 执行异常：{type(e).__name__}',
                    'tool_calls': calls}

    def _mock_agent(self, goal, tool_executor):
        """模拟模式：内置决策序列，但工具调用是真实执行（离线可演示）。"""
        import re as _re
        calls = []
        # 1) 查看资产台账
        if 'list_assets' in tool_executor:
            r = self._run_tool(tool_executor, 'list_assets', {})
            calls.append({'tool': 'list_assets', 'params': {}, 'result': r[:300]})
        # 2) 提取目标并发起扫描
        target = ''
        m = _re.search(r'(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?|[a-zA-Z0-9.-]+\.(?:com|cn|net|org|local|lan|example))', goal)
        if m:
            target = m.group(1)
        if not target:
            target = '127.0.0.1'
        profile = 'web_app_audit' if ('web' in goal.lower() or 'http' in goal.lower()) else 'full_pentest'
        if 'nmap_scan' in tool_executor:
            r = self._run_tool(tool_executor, 'nmap_scan', {'target': target, 'profile': profile})
            calls.append({'tool': 'nmap_scan', 'params': {'target': target, 'profile': profile}, 'result': r[:300]})
        # 3) 汇总分析
        summary = f'已完成对 {target} 的 {profile} 扫描（真实调用扫描引擎，共 {len(calls)} 次工具调用）。\n\n'
        summary += ('分析结论：基于工具返回的实际结果，目标暴露面已录入资产台账；'
                    '建议结合漏洞管理页的严重/高危清单按 P0→P1→P2 分级处置，'
                    '并优先验证边界设备与 Web 服务的已知 CVE。')
        out_text = goal + summary + json.dumps([c['result'] for c in calls], ensure_ascii=False)
        pt = estimate_tokens(goal)
        ct = estimate_tokens(out_text)
        return {'success': True, 'iterations': len(calls), 'tool_calls': calls,
                'analysis': summary,
                'usage': {'prompt_tokens': pt, 'completion_tokens': ct,
                          'total_tokens': pt + ct, 'estimated': True}}

    # ─── 真实 AI 调用 ──────────────────────────────────────────────────────────

    def _real_analyze(self, prompt: str, context: dict) -> dict:
        context_str = json.dumps(context, ensure_ascii=False, indent=2) if context else '无'
        full_prompt = f"""
扫描上下文：
{context_str}

分析请求：
{prompt}
"""
        try:
            provider = self._provider()
            text, usage = provider.chat(SYSTEM_PROMPT, full_prompt, max_tokens=1024)
            return {
                'success':   True,
                'analysis':  text,
                'model':     self._model_name(),
                'timestamp': datetime.now().isoformat(),
                'usage': usage,
            }
        except Exception as e:
            return {'success': False, 'error': f'AI 调用失败：{type(e).__name__}'}

    def _real_report(self, scan: dict) -> dict:
        vulns_summary = json.dumps(
            [{'name': v.get('name'), 'cve': v.get('cve'), 'cvss': v.get('cvss'),
              'severity': v.get('severity'), 'host': v.get('host')}
             for v in scan.get('_vuln_details', [])],
            ensure_ascii=False, indent=2
        )
        prompt = f"""
请为以下渗透测试结果生成专业报告：

目标：{scan.get('target')}
扫描配置：{scan.get('profile_name')}
扫描时间：{scan.get('started_at')} ~ {scan.get('finished_at')}
发现主机：{len(scan.get('hosts', []))} 台
风险评分：{scan.get('risk_score')} / 10

漏洞清单：
{vulns_summary}

请生成包含：执行摘要、主要发现、攻击链分析、修复建议（按优先级排序）的报告。
"""
        try:
            provider = self._provider()
            text, usage = provider.chat(SYSTEM_PROMPT, prompt, max_tokens=2048)
            return {
                'success':   True,
                'report':    text,
                'scan_id':   scan.get('id'),
                'generated': datetime.now().isoformat(),
                'usage': usage,
            }
        except Exception as e:
            return {'success': False, 'error': f'AI 调用失败：{type(e).__name__}'}

    # ─── 模拟分析（无 API Key 时） ─────────────────────────────────────────────

    def _mock_analyze(self, prompt: str, context: dict) -> dict:
        responses = {
            'cve': (
                '**漏洞分析**\n\n'
                '该漏洞属于严重级别，CVSS 评分 9.8，攻击向量为网络可达，无需用户交互。\n\n'
                '**潜在影响**：攻击者可在目标系统上执行任意代码，完全控制受影响主机。\n\n'
                '**攻击链**：互联网 → 暴露端口 → 利用漏洞 → 获取 Shell → 横向移动\n\n'
                '**修复建议**：立即应用官方补丁，同时配置 WAF 规则缓解攻击面。'
            ),
            'exploit': (
                '**攻击链分析**\n\n'
                '初始突破口：利用 CVE-2024-21762 获取目标系统 Shell（CVSS 9.8）\n\n'
                '横向移动：通过内网扫描发现 SMBv3 未修补主机，利用 EternalBlue 传播\n\n'
                '权限提升：利用 MySQL 弱口令获取数据库权限，通过 UDF 提权至 root\n\n'
                '持久化：写入 Crontab / 计划任务，植入反向 Shell\n\n'
                '**影响范围**：预计可横向控制内网 60%+ 主机'
            ),
            'remediation': (
                '**修复优先级排序**\n\n'
                '🔴 **P0 - 立即处理（24小时内）**\n'
                '1. 修复 CVE-2024-21762（Fortinet RCE）- 打补丁或临时关闭服务\n'
                '2. 修复 CVE-2021-44228（Log4Shell）- 升级 Log4j2 至 2.17.1+\n\n'
                '🟠 **P1 - 本周内处理**\n'
                '3. 修补 SMBGhost（CVE-2020-0796）- 应用 KB4551762\n'
                '4. 修改 MySQL 弱口令，禁止 root 远程登录\n\n'
                '🟡 **P2 - 本月内处理**\n'
                '5. 升级 OpenSSH 至最新版本\n'
                '6. 禁用 TLS 1.0/1.1，仅保留 TLS 1.2/1.3'
            ),
            'pivot': (
                '**横向移动路径分析**\n\n'
                '路径 1：192.168.10.5（Fortinet VPN）→ 内网网关 → 10.0.1.0/24 全段\n\n'
                '路径 2：192.168.10.22（Log4Shell）→ 服务账户凭据 → 数据库服务器集群\n\n'
                '路径 3：192.168.10.11（SMBGhost）→ 域控制器 → 全域主机\n\n'
                '**最高风险路径**：路径 3 可能导致域控沦陷，影响全部内网资产。\n\n'
                '建议在各子网间部署微隔离策略，限制非必要的 SMB/RDP 横向流量。'
            ),
        }
        # 关键词匹配
        p = prompt.lower()
        if 'cve' in p or '漏洞' in p or '解析' in p:
            key = 'cve'
        elif 'exploit' in p or '利用链' in p or '攻击链' in p:
            key = 'exploit'
        elif 'remedia' in p or '修复' in p or '建议' in p:
            key = 'remediation'
        else:
            key = 'pivot'

        return {
            'success':   True,
            'analysis':  responses[key],
            'model':     'mock (配置 ANTHROPIC_API_KEY 启用真实 AI)',
            'timestamp': datetime.now().isoformat(),
            'usage': {
                'prompt_tokens': estimate_tokens(prompt),
                'completion_tokens': estimate_tokens(responses[key]),
                'total_tokens': estimate_tokens(prompt) + estimate_tokens(responses[key]),
                'estimated': True,
            },
        }

    def _mock_report(self, scan: dict) -> dict:
        target  = scan.get('target', 'N/A')
        risk    = scan.get('risk_score', 0)
        n_vulns = len(scan.get('vuln_ids', []))

        report = f"""# LinkSec·AutoTest AI 渗透测试报告

**目标**：{target}  
**风险评分**：{risk} / 10  
**扫描时间**：{scan.get('started_at', 'N/A')} ~ {scan.get('finished_at', 'N/A')}  
**发现漏洞**：{n_vulns} 个  

---

## 一、执行摘要

本次渗透测试对目标 `{target}` 进行了全面的安全评估，共发现 **{n_vulns} 个安全漏洞**，综合风险评分为 **{risk}/10**（{"高风险" if risk >= 7 else "中风险" if risk >= 4 else "低风险"}）。

存在多个严重级别漏洞可被攻击者利用，建议按优先级立即开展修复工作。

---

## 二、主要发现

- 🔴 严重漏洞：可直接导致系统被完全控制
- 🟠 高危漏洞：攻击者可获取敏感信息或部分控制权
- 🟡 中危漏洞：增加攻击成功概率，需结合其他漏洞利用

---

## 三、修复建议（按优先级）

1. **立即修复**：所有 CVSS ≥ 9.0 的严重漏洞，优先打补丁并部署 WAF 缓解规则
2. **本周修复**：CVSS 7.0~8.9 的高危漏洞，重点关注远程可利用漏洞
3. **计划修复**：CVSS 4.0~6.9 的中危漏洞，纳入下次维护窗口

---

*报告由 LinkSec·AutoTest AI v3.2.1 自动生成*
"""
        return {
            'success':   True,
            'report':    report,
            'scan_id':   scan.get('id'),
            'generated': datetime.now().isoformat(),
            'usage': {
                'prompt_tokens': estimate_tokens(target),
                'completion_tokens': estimate_tokens(report),
                'total_tokens': estimate_tokens(target) + estimate_tokens(report),
                'estimated': True,
            },
        }
