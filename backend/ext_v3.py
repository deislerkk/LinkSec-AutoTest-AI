# -*- coding: utf-8 -*-
"""
LinkSec·AutoTest AI v3.3 — 扩展模块（补齐功能）

新增能力：
  · 资产管理（域名/IP/端口/服务 归档、去重、合并、导入导出、扫描覆盖、漏洞关联）
  · 平台 RBAC（多用户 / 角色 / 登录令牌 / 按资源鉴权）
  · 人机协同审批（高危操作审批模式，决策留痕，通过后自动回放执行）
  · 机器人接入（企业微信/钉钉/飞书/Slack/Telegram/QQ/通用 Webhook 通道管理）
  · SQLite 持久化（内存存储快照落盘，重启恢复）
  · 漏洞状态流转（detected→confirmed→exploited→remediated）
  · 攻击链图谱 + 步骤回放数据
  · AI 多智能体编排（single / deep / plan-execute / supervisor）
  · 渗透报告导出（Markdown / HTML）

注：未包含任何目标域名/网站拦截（如政府域名保护）功能。
"""
import re
import os
import secrets
import uuid

from flask import jsonify, request, Response

import storage as storage_mod
import rbac as rbac_mod
import assets as assets_mod
import approvals as approvals_mod
import bots as bots_mod
import token_usage as token_mod
import components as comp_mod
import agents as agents_mod
import code_audit as code_audit_mod

# 高危操作（需审批）：method + 正则路径 → 展示名
HIGH_RISK_RULES = (
    (re.compile(r'^POST$'), re.compile(r'^/api/c2/sessions/[^/]+/command$'), 'C2 指令下发'),
    (re.compile(r'^POST$'), re.compile(r'^/api/webshells/[^/]+/exec$'), 'WebShell 执行'),
    (re.compile(r'^POST$'), re.compile(r'^/api/terminal/exec$'), '终端命令执行'),
    (re.compile(r'^POST$'), re.compile(r'^/api/terminal/stream$'), '终端流式执行'),
    (re.compile(r'^POST$'), re.compile(r'^/api/skills/[^/]+/execute$'), '技能包执行'),
    (re.compile(r'^POST$'), re.compile(r'^/api/c2/payload$'), 'Payload 生成'),
)

VULN_STATUS_FLOW = {
    'detected':   ('confirmed', 'remediated'),
    'confirmed':  ('exploited', 'remediated', 'detected'),
    'exploited':  ('remediated', 'confirmed'),
    'remediated': ('detected',),
}
VULN_STATUS_CN = {'detected': '已检测', 'confirmed': '已确认', 'exploited': '已验证利用', 'remediated': '已修复'}


def _uid():
    return str(uuid.uuid4())[:8]


def _now():
    import datetime
    return datetime.datetime.now().isoformat()


def register(app, G):
    """G 为 app.py 的 globals()：提供内存存储与工具函数。"""
    _audit = G.get('_audit')
    scan_engine = G['scan_engine']
    ai_analyst = G['ai_analyst']

    # ── 新增内存存储 ────────────────────────────────────────────────────────
    users = {}
    roles = {}
    _assets = {}
    _approvals = {}
    _bot_channels = {}
    _components = {}

    # ── SQLite 持久化 ───────────────────────────────────────────────────────
    storage = storage_mod.Storage()
    for name in ('projects', 'vulns_db', 'chains', 'webshells', 'c2_sessions',
                 'knowledge', 'skills', 'tasks', 'audit_logs', 'notifications'):
        ref = G.get('_' + name)
        if ref is not None:
            storage.register(name, ref)
    storage.register('scans', scan_engine._scans)
    storage.register('vulns', scan_engine._vulns)
    storage.register('settings', scan_engine._settings)
    storage.register('users', users)
    storage.register('roles', roles)
    storage.register('assets', _assets)
    storage.register('approvals', _approvals)
    storage.register('bot_channels', _bot_channels)
    # v3.11：智能体中心（命名智能体：侦察/分析/利用/报告 + 自定义）
    _agents_store = {}
    storage.register('agents', _agents_store)
    agent_center = agents_mod.AgentCenter(_agents_store)
    # v3.13：智能体执行记录（单智能体运行 / 编排中心）
    _agent_runs = []
    storage.register('agent_runs', _agent_runs)
    # v3.14：自然语言源码审计（移植 ocr-agent 编排模式）
    _code_audit = code_audit_mod.CodeAudit(scan_engine.get_settings, ai_analyst)
    storage.register('code_audit_jobs', _code_audit.jobs)
    # AI 编排（supervisor 等模式）引用启用中的智能体名册
    ai_analyst.bind_agents(agent_center.roster)
    storage.register('token_records', token_mod.LEDGER.records)
    storage.register('components', _components)
    # v3.12：无状态 token 签名密钥（跨 worker 一致，修复 KB-01 会话分裂）
    _auth_secret_store = {}
    storage.register('auth_secret', _auth_secret_store)
    storage.load()

    _secret = os.environ.get('LINKSEC_SECRET') or _auth_secret_store.get('v') or secrets.token_hex(32)
    _auth_secret_store['v'] = _secret

    # ── v3.9：重启恢复校验 — 上次运行中/待处理的任务标记为 interrupted（任务持久化补强）──
    def _reconcile_interrupted():
        n = 0
        for s in scan_engine._scans.values():
            if s.get('status') in ('running', 'pending'):
                s['status'] = 'interrupted'
                s['finished_at'] = _now()
                n += 1
        for t in G.get('_tasks', {}).values():
            if t.get('status') in ('running', 'pending'):
                t['status'] = 'interrupted'
                t['updated_at'] = _now()
                n += 1
        # v3.14：源码审计作业中断标记
        for j in _code_audit.jobs.values():
            if j.get('status') in ('pending', 'planning', 'running'):
                j['status'] = 'interrupted'
                j['error'] = '服务重启，作业中断（请重新发起）'
                n += 1
        # v4.2.0（F4）：审批 executing 窗口残留回收——重启后置 failed 并清除一次性凭证
        for a in _approvals.values():
            if a.get('status') == 'executing':
                a['status'] = 'failed'
                a.pop('exec_key', None)
                a['result'] = '服务重启，回放执行中断'
                n += 1
        if n and _audit:
            _audit('system_boot', f'启动恢复：{n} 个运行中任务标记为 interrupted')
    _reconcile_interrupted()

    # ── RBAC ────────────────────────────────────────────────────────────────
    rbac = rbac_mod.RBAC(users, roles, secret=_secret)
    # 注意：get_settings() 返回副本，默认值必须写回真实 _settings（否则不生效）
    _s = scan_engine._settings
    for _k, _v in {
        'auth_enabled': True, 'approval_mode': False, 'approval_admin_bypass': False,
        'ai_mode': 'single',
        # v3.9：LLM 供应商配置（mock / anthropic / glm / deepseek / kimi / openai_compatible）
        'llm_provider': '', 'llm_model': '', 'llm_api_key': '', 'llm_base_url': '',
        # v3.10：功能收敛开关（C2/WebShell 默认隐藏，前端不展示入口）
        'c2_enabled': False, 'webshell_enabled': False,
        # v3.13：终端功能收敛（默认隐藏，管理员可在系统设置启用）
        'terminal_enabled': False,
    }.items():
        _s.setdefault(_k, _v)

    def auth_enabled():
        return bool(scan_engine.get_settings().get('auth_enabled', True))

    auth_gate = rbac_mod.make_auth_gate(rbac, auth_enabled)

    # ── 资产 / 审批 / 组件 ────────────────────────────────────────────────────
    asset_store = assets_mod.AssetStore(_assets)
    asset_store.rebuild_index()
    comp_store = comp_mod.ComponentStore(_components)
    comp_store.rebuild_index()
    approvals = approvals_mod.ApprovalStore(_approvals, audit_cb=_audit)

    # ── 全局钩子：登录保护 → 审批拦截 ──────────────────────────────────────
    @app.before_request
    def _gate_auth():
        return auth_gate()

    @app.before_request
    def _gate_approval():
        if request.method == 'OPTIONS':
            return None
        if not request.path.startswith('/api/'):
            return None
        # v3.5：审批回放使用一次性 exec_key（仅 approve 流程内部持有），且仅 executing 状态可执行
        exec_key = request.headers.get('X-Approval-Exec', '')
        if exec_key:
            matched = any(a.get('status') == 'executing' and a.get('exec_key') == exec_key
                          for a in _approvals.values())
            if matched:
                return None
        if not scan_engine.get_settings().get('approval_mode', False):
            return None
        user = getattr(request, '_user', None)
        if not user:
            return None  # 未登录由鉴权门处理
        # v3.5：admin 免审批改为可配置，默认关闭（admin 同样需审批，杜绝审批形同虚设）
        if user.get('role') == 'admin' and scan_engine.get_settings().get('approval_admin_bypass', False):
            return None
        for mre, pre, name in HIGH_RISK_RULES:
            if mre.match(request.method) and pre.match(request.path):
                body = request.get_json(silent=True) or {}
                a = approvals.create(name, request.method, request.path, body,
                                     request.query_string.decode('utf-8'),
                                     user.get('username', ''))
                return jsonify({
                    'status': 'pending_approval',
                    'approval_id': a['id'],
                    'message': f'操作「{name}」需要审批，已生成审批单 {a["id"]}',
                }), 202
        return None

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # 认证 / 用户 / 角色
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    @app.route('/api/auth/login', methods=['POST'])
    def auth_login():
        d = request.get_json(silent=True) or {}
        token, err = rbac.login(d.get('username', ''), d.get('password', ''))
        if not token:
            return jsonify({'error': err}), 401
        user = rbac.resolve(token)
        _audit('auth_login', f'用户 {user["username"]} 登录')
        return jsonify({'token': token, 'user': {k: user[k] for k in
                        ('id', 'username', 'name', 'role') if k in user},
                        'must_change_password': bool(user.get('must_change_password'))})

    @app.route('/api/auth/logout', methods=['POST'])
    def auth_logout():
        rbac.logout(rbac_mod.extract_token())
        return jsonify({'status': 'ok'})

    @app.route('/api/auth/me', methods=['GET'])
    def auth_me():
        user = getattr(request, '_user', None) or rbac.resolve(rbac_mod.extract_token())
        if not user:
            return jsonify({'error': '未登录'}), 401
        return jsonify({k: user[k] for k in ('id', 'username', 'name', 'role') if k in user})

    @app.route('/api/auth/password', methods=['PUT'])
    def auth_password():
        user = getattr(request, '_user', None)
        if not user:
            return jsonify({'error': '未登录'}), 401
        d = request.get_json(silent=True) or {}
        ok, err = rbac.change_password(user['username'], d.get('old_password', ''), d.get('new_password', ''))
        if not ok:
            return jsonify({'error': err}), 400
        _audit('auth_password', f'用户 {user["username"]} 修改密码')
        return jsonify({'status': 'ok'})

    @app.route('/api/users', methods=['GET'])
    def list_users():
        return jsonify([{k: u[k] for k in ('id', 'username', 'name', 'role', 'status', 'created_at', 'last_login') if k in u}
                        for u in users.values()])

    @app.route('/api/users', methods=['POST'])
    def create_user():
        d = request.get_json(silent=True) or {}
        u, err = rbac.create_user(d.get('username', ''), d.get('password', ''), d.get('role', 'viewer'), d.get('name', ''))
        if not u:
            return jsonify({'error': err}), 400
        _audit('user_create', f'创建用户 {u["username"]}（{u["role"]}）')
        return jsonify({k: u[k] for k in ('id', 'username', 'name', 'role', 'status', 'created_at')}), 201

    @app.route('/api/users/<username>', methods=['PUT', 'DELETE'])
    def user_ops(username):
        if request.method == 'PUT':
            u = users.get(username)
            if not u:
                return jsonify({'error': '用户不存在'}), 404
            d = request.get_json(silent=True) or {}
            if 'role' in d and d['role'] in rbac_mod.ROLE_NAMES:
                u['role'] = d['role']
            if 'name' in d:
                u['name'] = d['name']
            if 'status' in d:
                u['status'] = d['status']
            if d.get('password'):
                # v3.5：统一走 scrypt 哈希
                u.pop('salt', None)
                u['pwd'] = rbac_mod._make_pwd_hash(d['password'])
                u['must_change_password'] = True
            _audit('user_update', f'更新用户 {username}')
            # 不回显哈希与盐
            return jsonify({k: u[k] for k in
                            ('id', 'username', 'name', 'role', 'status', 'created_at', 'last_login',
                             'must_change_password') if k in u})
        me = getattr(request, '_user', None)
        ok, err = rbac.delete_user(username, me.get('username') if me else '')
        if not ok:
            return jsonify({'error': err}), 400
        _audit('user_delete', f'删除用户 {username}')
        return jsonify({'deleted': username})

    @app.route('/api/roles', methods=['GET'])
    def list_roles():
        return jsonify(list(roles.values()))

    # ── v3.11：角色管理（自定义角色 + 权限组合；写操作由 auth gate 限定 admin）──
    @app.route('/api/roles/catalog', methods=['GET'])
    def roles_catalog():
        return jsonify({'items': [{'id': k, 'name': v}
                                  for k, v in rbac_mod.PERM_CATALOG.items()]})

    @app.route('/api/roles', methods=['POST'])
    def create_role():
        body = request.get_json(silent=True) or {}
        r, err = rbac.create_role(body.get('id'), body.get('name', ''),
                                  body.get('perms', []))
        if err:
            return jsonify({'error': err}), 400
        _audit('role_create', f"创建角色 {r['id']}（{r['name']}，{len(r['perms'])} 项权限）")
        return jsonify(r), 201

    @app.route('/api/roles/<rid>', methods=['PUT'])
    def update_role(rid):
        body = request.get_json(silent=True) or {}
        r, err = rbac.update_role(rid, body.get('name'), body.get('perms'))
        if err:
            return jsonify({'error': err}), 400
        _audit('role_update', f"更新角色 {rid}（权限 {len(r.get('perms', []))} 项）")
        return jsonify(r)

    @app.route('/api/roles/<rid>', methods=['DELETE'])
    def delete_role(rid):
        r, err = rbac.delete_role(rid)
        if err:
            return jsonify({'error': err}), 400
        _audit('role_delete', f"删除角色 {rid}")
        return jsonify({'deleted': rid})

    # ── v3.11：智能体管理（命名智能体 CRUD/启停；写操作 admin-only）──────────
    @app.route('/api/agents', methods=['GET'])
    def list_agents():
        return jsonify(agent_center.list())

    @app.route('/api/agents', methods=['POST'])
    def create_agent():
        body = request.get_json(silent=True) or {}
        rec, err = agent_center.create(body)
        if err:
            return jsonify({'error': err}), 400
        _audit('agent_create', f"创建智能体 {rec['id']}（{rec['name']}）")
        return jsonify(rec), 201

    @app.route('/api/agents/<aid>', methods=['PUT'])
    def update_agent(aid):
        body = request.get_json(silent=True) or {}
        rec, err = agent_center.update(aid, body)
        if err:
            return jsonify({'error': err}), 400
        _audit('agent_update', f"更新智能体 {aid}")
        return jsonify(rec)

    @app.route('/api/agents/<aid>', methods=['DELETE'])
    def delete_agent(aid):
        rec, err = agent_center.delete(aid)
        if err:
            return jsonify({'error': err}), 400
        _audit('agent_delete', f"删除智能体 {aid}")
        return jsonify({'deleted': aid})

    @app.route('/api/agents/<aid>/toggle', methods=['POST'])
    def toggle_agent(aid):
        rec, err = agent_center.toggle(aid)
        if err:
            return jsonify({'error': err}), 400
        _audit('agent_toggle', f"智能体 {aid} → {'启用' if rec.get('enabled') else '禁用'}")
        return jsonify(rec)

    # ── v3.13：智能体编排（命名智能体按职责+工具白名单执行）──
    _SCAN_TOOL_NAMES = {'nmap', 'masscan', 'nikto', 'hydra', 'enum4linux', 'whatweb',
                        'gobuster', 'smbclient', 'nuclei', 'subfinder', 'ffuf', 'sqlmap', 'curl'}

    def _record_run(kind, agent_id, agent_name, goal, result):
        rec = {'id': _uid(), 'kind': kind, 'agent_id': agent_id, 'agent_name': agent_name,
               'goal': (goal or '')[:200], 'status': 'success' if result.get('success') else 'error',
               'summary': (result.get('analysis') or result.get('summary') or
                           result.get('error') or '')[:300],
               'tool_calls': len(result.get('tool_calls', [])),
               'created_at': _now()}
        _agent_runs.insert(0, rec)
        del _agent_runs[100:]   # 保留最近 100 条
        return rec

    def _scan_tool_executor(agent):
        """按智能体工具白名单构建执行器（工具名 → 真实扫描引擎）。"""
        allow = set(agent.get('tools') or [])
        has_scan = bool(allow & _SCAN_TOOL_NAMES)
        executor = {}

        def _run_scan_sync(target, profile='quick_recon'):
            try:
                sid = scan_engine.create_scan(target, profile)
                scan_engine.run_scan(sid)
                s = scan_engine.get_scan(sid) or {}
                return (f'扫描 {sid} 完成：{s.get("profile_name","")}，主机 {len(s.get("hosts", []))} 台，'
                        f'漏洞 {len(s.get("vuln_ids", []))} 个，风险 {s.get("risk_score", 0)}/10，'
                        f'实际执行工具 {len(s.get("tools_used", []))} 项')
            except Exception as e:
                return f'扫描启动异常：{type(e).__name__}'

        def _get_scan(scan_id):
            s = scan_engine.get_scan(scan_id)
            if not s:
                return '扫描不存在'
            return (f'目标 {s.get("target")}，状态 {s.get("status")}，'
                    f'主机 {len(s.get("hosts", []))} 台，漏洞 {len(s.get("vuln_ids", []))} 个，'
                    f'风险 {s.get("risk_score", 0)}/10')

        def _create_report(scan_id):
            s = scan_engine.get_scan(scan_id)
            if not s:
                return '扫描不存在'
            r = ai_analyst.generate_report(s)
            return (r.get('report', '') or '')[:1000]

        if has_scan:
            executor['nmap_scan'] = _run_scan_sync
            executor['get_scan'] = _get_scan
        if agent.get('id') == 'reporter' or (not allow):
            executor['create_report'] = _create_report
        return executor

    @app.route('/api/agents/<aid>/run', methods=['POST'])
    def run_agent(aid):
        rec = agent_center.get(aid)
        if not rec:
            return jsonify({'error': '智能体不存在'}), 404
        if not rec.get('enabled'):
            return jsonify({'error': '智能体已禁用，请先启用'}), 400
        d = request.get_json(silent=True) or {}
        goal = (d.get('goal') or '').strip()
        if not goal:
            return jsonify({'error': '目标（goal）不能为空'}), 400
        max_iters = min(int(d.get('max_iters', 20)), 40)  # v4.2.0：工具集扩充后放宽轮次
        executor = _scan_tool_executor(rec)
        # v3.13：以该智能体的系统提示词作为职责与行为边界
        result = ai_analyst.agent_run(goal, executor, max_iters=max_iters,
                                      system=(rec.get('prompt') or None))
        run = _record_run('agent', aid, rec.get('name', aid), goal, result)
        _audit('agent_run', f"智能体 {aid}（{rec.get('name')}）执行：{goal[:60]} → "
                            f"{'成功' if result.get('success') else '失败'}，工具调用 {len(result.get('tool_calls', []))} 次")
        result['run_id'] = run['id']
        result['agent'] = rec.get('name')
        result['tools_whitelist'] = rec.get('tools') or []
        return jsonify(result)

    @app.route('/api/agents/orchestrate', methods=['POST'])
    def orchestrate_agents():
        d = request.get_json(silent=True) or {}
        goal = (d.get('goal') or '').strip()
        mode = d.get('mode') or 'supervisor'
        if not goal:
            return jsonify({'error': '目标（goal）不能为空'}), 400
        ids = d.get('agents') or []
        selected = [agent_center.get(aid) for aid in ids if agent_center.get(aid)]
        selected = [a for a in selected if a.get('enabled')]
        if not selected:
            return jsonify({'error': '未选择启用的智能体'}), 400
        result = ai_analyst.orchestrate(goal, mode, roster=selected)
        run = _record_run('orchestrate', ','.join(ids), f'编排中心（{len(selected)} 智能体）',
                          goal, result)
        result['run_id'] = run['id']
        return jsonify(result)

    @app.route('/api/agents/runs', methods=['GET'])
    def list_agent_runs():
        return jsonify(_agent_runs[:50])

    # ── v3.14：自然语言源码审计（ocr-agent 编排模式：NL → 计划 → 异步审计 → 可视化）──
    @app.route('/api/code-audit/plan', methods=['POST'])
    def code_audit_plan():
        d = request.get_json(silent=True) or {}
        repo = (d.get('repo_path') or '').strip()
        requirement = (d.get('requirement') or '').strip()
        if not requirement:
            return jsonify({'error': '审计需求（自然语言）不能为空'}), 400
        if repo and not os.path.isdir(repo):
            return jsonify({'error': f'仓库路径不存在：{repo}'}), 400
        plan = _code_audit.plan(repo, requirement)
        _audit('code_audit_plan', f'源码审计计划：{requirement[:60]} → {len(plan.get("tasks", []))} 个任务')
        return jsonify({'plan': plan, 'tree': code_audit_mod.dir_tree(repo) if repo else ''})

    @app.route('/api/code-audit/jobs', methods=['POST'])
    def code_audit_create():
        d = request.get_json(silent=True) or {}
        repo = (d.get('repo_path') or '').strip()
        requirement = (d.get('requirement') or '').strip()
        if not requirement:
            return jsonify({'error': '审计需求不能为空'}), 400
        if repo and not os.path.isdir(repo):
            return jsonify({'error': f'仓库路径不存在：{repo}'}), 400
        job = _code_audit.create_job(repo, requirement, plan=d.get('plan'))
        _audit('code_audit_job', f'源码审计作业 {job["id"]}：{requirement[:60]}')
        return jsonify({'job_id': job['id'], 'status': job['status']}), 201

    @app.route('/api/code-audit/jobs/<jid>', methods=['GET'])
    def code_audit_get(jid):
        job = _code_audit.get_job(jid)
        if not job:
            return jsonify({'error': '作业不存在'}), 404
        return jsonify(job)

    @app.route('/api/code-audit/jobs', methods=['GET'])
    def code_audit_list():
        return jsonify(sorted(_code_audit.jobs.values(),
                              key=lambda j: j.get('created_at', ''), reverse=True)[:20])

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # 资产管理
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    @app.route('/api/assets', methods=['GET'])
    def list_assets():
        return jsonify(asset_store.query(
            atype=request.args.get('type'), risk=request.args.get('risk'),
            status=request.args.get('status'), q=request.args.get('q'),
            page=int(request.args.get('page', 1)), per=int(request.args.get('per_page', 50))))

    @app.route('/api/assets', methods=['POST'])
    def create_asset():
        d = request.get_json(silent=True) or {}
        asset, dup = asset_store.create(d.get('type', 'ip'), d.get('value', ''),
                                        owner=d.get('owner', ''), business=d.get('business', ''),
                                        risk=d.get('risk'), tags=d.get('tags', []), notes=d.get('notes', ''))
        if asset is None:
            return jsonify({'error': dup}), 400
        if dup == 'duplicate':
            return jsonify({'asset': asset, 'duplicate': True}), 200
        _audit('asset_create', f'新增资产 {asset["type"]}:{asset["value"]}')
        return jsonify(asset), 201

    @app.route('/api/assets/stats', methods=['GET'])
    def assets_stats():
        return jsonify(asset_store.stats())

    @app.route('/api/assets/import', methods=['POST'])
    def import_assets():
        d = request.get_json(silent=True) or {}
        fmt = d.get('format', 'csv')
        content = d.get('content', '')
        try:
            if fmt == 'json':
                created, dup = asset_store.import_json(content)
            else:
                created, dup = asset_store.import_csv(content)
        except Exception as e:
            return jsonify({'error': f'解析失败：{e}'}), 400
        _audit('asset_import', f'导入资产：新增 {created}，去重 {dup}')
        return jsonify({'created': created, 'duplicated': dup})

    @app.route('/api/assets/export', methods=['GET'])
    def export_assets():
        fmt = request.args.get('format', 'csv')
        if fmt == 'json':
            body, mime = asset_store.export_json(), 'application/json'
        else:
            body, mime = asset_store.export_csv(), 'text/csv; charset=utf-8'
        return Response(body, mimetype=mime, headers={
            'Content-Disposition': f'attachment; filename=assets.{fmt}'})

    @app.route('/api/assets/merge', methods=['POST'])
    def merge_assets():
        d = request.get_json(silent=True) or {}
        primary, err = asset_store.merge(d.get('ids', []))
        if primary is None:
            return jsonify({'error': err}), 400
        _audit('asset_merge', f'合并资产 → {primary["type"]}:{primary["value"]}')
        return jsonify(primary)

    @app.route('/api/assets/<aid>', methods=['GET', 'PUT', 'DELETE'])
    def asset_ops(aid):
        if request.method == 'GET':
            a = _assets.get(aid)
            return jsonify(a) if a else (jsonify({'error': '不存在'}), 404)
        if request.method == 'PUT':
            a = asset_store.update(aid, request.get_json(silent=True) or {})
            if not a:
                return jsonify({'error': '不存在'}), 404
            _audit('asset_update', f'更新资产 {a["type"]}:{a["value"]}')
            return jsonify(a)
        a = asset_store.delete(aid)
        if not a:
            return jsonify({'error': '不存在'}), 404
        _audit('asset_delete', f'删除资产 {a["type"]}:{a["value"]}')
        return jsonify({'deleted': aid})

    @app.route('/api/assets/<aid>/link-vuln', methods=['POST'])
    def asset_link_vuln(aid):
        d = request.get_json(silent=True) or {}
        if not asset_store.link_vuln(aid, d.get('vuln_id', '')):
            return jsonify({'error': '资产不存在'}), 404
        return jsonify({'status': 'ok'})

    @app.route('/api/assets/<aid>/link-scan', methods=['POST'])
    def asset_link_scan(aid):
        d = request.get_json(silent=True) or {}
        if not asset_store.link_scan(aid, d.get('scan_id', '')):
            return jsonify({'error': '资产不存在'}), 404
        return jsonify({'status': 'ok'})

    # 扫描创建后自动匹配资产覆盖：见 app.py create_scan 中的调用
    # （app.ext_v3['assets'].mark_scan_coverage(target)）

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # 组件管理（v3.6.0：资产 → 组件 → 漏洞 的中间层）
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    @app.route('/api/components', methods=['GET'])
    def list_components():
        return jsonify(comp_store.query(
            ctype=request.args.get('type'), q=request.args.get('q'),
            page=int(request.args.get('page', 1)), per=int(request.args.get('per_page', 100))))

    @app.route('/api/components', methods=['POST'])
    def create_component():
        d = request.get_json(silent=True) or {}
        comp, dup = comp_store.create(d.get('name', ''), d.get('version', ''),
                                      d.get('type', 'other'),
                                      vendor=d.get('vendor', ''), tags=d.get('tags', []),
                                      notes=d.get('notes', ''))
        if comp is None:
            return jsonify({'error': dup}), 400
        if dup == 'duplicate':
            return jsonify({'component': comp, 'duplicate': True}), 200
        _audit('component_create', f'新增组件 {comp["name"]} {comp["version"]}')
        return jsonify(comp), 201

    @app.route('/api/components/stats', methods=['GET'])
    def components_stats():
        return jsonify(comp_store.stats())

    @app.route('/api/components/extract', methods=['POST'])
    def extract_components():
        d = request.get_json(silent=True) or {}
        scan_id = d.get('scan_id', '')
        if not scan_id:
            # 默认对最近一次扫描提取
            scans = scan_engine.get_all_scans()
            scan_id = scans[0]['id'] if scans else ''
        if not scan_id:
            return jsonify({'error': '没有可提取的扫描'}), 400
        created, updated = comp_store.extract_by_scan_id(scan_engine.get_scan, scan_id)[0] or (0, 0)
        _audit('component_extract', f'从扫描 {scan_id} 提取组件：新增 {created}，更新 {updated}')
        return jsonify({'created': created, 'updated': updated})

    @app.route('/api/components/<cid>', methods=['GET', 'PUT', 'DELETE'])
    def component_ops(cid):
        if request.method == 'GET':
            c = _components.get(cid)
            return jsonify(c) if c else (jsonify({'error': '不存在'}), 404)
        if request.method == 'PUT':
            c = comp_store.update(cid, request.get_json(silent=True) or {})
            if not c:
                return jsonify({'error': '不存在'}), 404
            _audit('component_update', f'更新组件 {c["name"]} {c["version"]}')
            return jsonify(c)
        c = comp_store.delete(cid)
        if not c:
            return jsonify({'error': '不存在'}), 404
        _audit('component_delete', f'删除组件 {c["name"]} {c["version"]}')
        return jsonify({'deleted': cid})

    @app.route('/api/components/<cid>/vulns', methods=['GET', 'POST'])
    def component_vulns(cid):
        c = _components.get(cid)
        if not c:
            return jsonify({'error': '组件不存在'}), 404
        if request.method == 'POST':
            d = request.get_json(silent=True) or {}
            comp_store.link_vuln(cid, d.get('vuln_id', ''))
            _audit('component_link_vuln', f'组件 {c["name"]} 关联漏洞 {d.get("vuln_id", "")}')
        vulns = [scan_engine.get_vulnerability(v) for v in c.get('vuln_ids', [])]
        return jsonify([v for v in vulns if v])

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # 机器人接入
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    @app.route('/api/bots/types', methods=['GET'])
    def bot_types():
        return jsonify(bots_mod.CHANNEL_DEFS)

    @app.route('/api/bots/channels', methods=['GET'])
    def list_bot_channels():
        # v3.5：敏感字段掩码，不回显明文密钥
        return jsonify([bots_mod.mask_channel(c) for c in _bot_channels.values()])

    @app.route('/api/bots/channels', methods=['POST'])
    def create_bot_channel():
        d = request.get_json(silent=True) or {}
        ctype = d.get('type', 'webhook')
        if ctype not in bots_mod.CHANNEL_DEFS:
            return jsonify({'error': f'不支持的通道类型：{ctype}'}), 400
        cid = _uid()
        _bot_channels[cid] = {
            'id': cid, 'name': d.get('name', bots_mod.CHANNEL_DEFS[ctype]['name']),
            'type': ctype, 'config': d.get('config', {}),
            'enabled': d.get('enabled', True), 'created_at': _now(),
        }
        _audit('bot_channel_create', f'新增机器人通道 {_bot_channels[cid]["name"]}（{ctype}）')
        return jsonify(bots_mod.mask_channel(_bot_channels[cid])), 201

    @app.route('/api/bots/channels/<cid>', methods=['PUT', 'DELETE'])
    def bot_channel_ops(cid):
        ch = _bot_channels.get(cid)
        if not ch:
            return jsonify({'error': '不存在'}), 404
        if request.method == 'PUT':
            d = request.get_json(silent=True) or {}
            if 'config' in d:
                ch['config'].update(d['config'])
            for k in ('name', 'enabled'):
                if k in d:
                    ch[k] = d[k]
            return jsonify(bots_mod.mask_channel(ch))
        del _bot_channels[cid]
        _audit('bot_channel_delete', f'删除机器人通道 {ch["name"]}')
        return jsonify({'deleted': cid})

    @app.route('/api/bots/channels/<cid>/test', methods=['POST'])
    def test_bot_channel(cid):
        ch = _bot_channels.get(cid)
        if not ch:
            return jsonify({'error': '不存在'}), 404
        d = request.get_json(silent=True) or {}
        status = bots_mod.send_to_channel(ch, d.get('title', 'LinkSec 测试通知'),
                                          d.get('message', '通道连接测试'))
        return jsonify({'channel_id': cid, 'status': status})

    @app.route('/api/bots/send', methods=['POST'])
    def bots_send():
        d = request.get_json(silent=True) or {}
        cids = d.get('channel_ids') or list(_bot_channels.keys())
        title, message = d.get('title', ''), d.get('message', '')
        results = {}
        for cid in cids:
            ch = _bot_channels.get(cid)
            if not ch:
                results[cid] = '通道不存在'
                continue
            results[cid] = bots_mod.send_to_channel(ch, title, message)
        _audit('bot_send', f'机器人通知「{title}」→ {len(cids)} 个通道')
        return jsonify(results)

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # 人机协同审批
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    @app.route('/api/approvals', methods=['GET'])
    def list_approvals():
        return jsonify(approvals.list(status=request.args.get('status')))

    @app.route('/api/approvals/<aid>', methods=['GET'])
    def get_approval(aid):
        a = _approvals.get(aid)
        return jsonify(a) if a else (jsonify({'error': '不存在'}), 404)

    @app.route('/api/approvals/<aid>/approve', methods=['POST'])
    def approve_approval(aid):
        user = getattr(request, '_user', None)
        if not user:
            return jsonify({'error': '未登录'}), 401
        # v4.2.0（F3）：审批人角色门控——高危操作审批仅限管理员（叠加职责分离）
        if user.get('role') != 'admin':
            return jsonify({'error': '仅管理员可审批高危操作（角色门控）'}), 403
        if user.get('username') == _approvals.get(aid, {}).get('requester'):
            return jsonify({'error': '不能审批自己提交的申请（职责分离）'}), 403
        a, err = approvals.decide(aid, 'approve', user.get('username', ''))
        if not a:
            return jsonify({'error': err}), 400
        if a['status'] != 'approved':
            return jsonify({'error': err or '状态异常'}), 409
        # v3.5：回放执行使用一次性 exec_key，状态先置为 executing（杜绝重放窗口）
        import secrets
        exec_key = secrets.token_hex(16)
        a['exec_key'] = exec_key
        a['status'] = 'executing'
        try:
            with app.test_client() as c:
                # v4.2.0（F6）：回放补全 Content-Type/User-Agent，保证与原始请求形态一致
                resp = c.open(a['path'], method=a['method'], json=a['json_body'],
                              query_string=a['query_string'],
                              headers={'X-Approval-Exec': exec_key,
                                       'Content-Type': 'application/json',
                                       'User-Agent': 'LinkSec-HITL-Replay',
                                       'Authorization': 'Bearer ' + (rbac_mod.extract_token() or '')})
                result = resp.get_json(silent=True)
                approvals.record_exec(aid, 'executed' if resp.status_code < 400 else 'failed',
                                      result, resp.status_code)
                a.pop('exec_key', None)
                return jsonify({'status': 'executed', 'approval': _approvals[aid]}), resp.status_code
        except Exception as e:
            a.pop('exec_key', None)
            approvals.record_exec(aid, 'failed', '执行异常，详见审计日志')
            print(f'[approval] 审批单 {aid} 执行异常：{e}')
            return jsonify({'error': '执行失败，详见审计日志'}), 500

    @app.route('/api/approvals/<aid>/deny', methods=['POST'])
    def deny_approval(aid):
        user = getattr(request, '_user', None)
        if not user:
            return jsonify({'error': '未登录'}), 401
        # v4.2.0（F3）：驳回同样限管理员
        if user.get('role') != 'admin':
            return jsonify({'error': '仅管理员可处理高危操作审批（角色门控）'}), 403
        a, err = approvals.decide(aid, 'deny', user.get('username', ''))
        if not a:
            return jsonify({'error': err}), 400
        return jsonify(a)

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # 漏洞状态流转
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    @app.route('/api/vulnerabilities/<vid>/status', methods=['POST'])
    def vuln_status(vid):
        v = scan_engine.get_vulnerability(vid)
        if not v:
            return jsonify({'error': '不存在'}), 404
        d = request.get_json(silent=True) or {}
        new_status = d.get('status')
        cur = v.get('status', 'detected')
        if new_status not in VULN_STATUS_FLOW:
            return jsonify({'error': '非法状态'}), 400
        if cur != new_status and new_status not in VULN_STATUS_FLOW.get(cur, ()):
            return jsonify({'error': f'不允许的状态流转：{cur} → {new_status}'}), 400
        v['status'] = new_status
        if new_status == 'remediated':
            v['remediated_at'] = _now()
        _audit('vuln_status', f'漏洞 {vid} 状态：{VULN_STATUS_CN.get(cur)} → {VULN_STATUS_CN.get(new_status)}')
        return jsonify(v)

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # 攻击链图谱 + 步骤回放
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    @app.route('/api/chains/<cid>/graph', methods=['GET'])
    def chain_graph(cid):
        c = G.get('_chains', {}).get(cid)
        if not c:
            return jsonify({'error': '不存在'}), 404
        # v4.2.0：自动构建链携带确定性 DAG，直接返回（节点/边含权重与证据）
        if c.get('graph'):
            return jsonify({'id': cid, 'name': c.get('name'),
                            'risk_score': c.get('risk_score'),
                            'nodes': c['graph'].get('nodes', []),
                            'edges': c['graph'].get('edges', [])})
        nodes, edges = [], []
        prev = None
        for i, s in enumerate(c.get('steps', [])):
            nid = f'n{i}'
            nodes.append({'id': nid, 'label': s.get('action', '')[:28],
                          'target': s.get('target', ''), 'result': s.get('result', ''),
                          'status': s.get('status', 'done'), 'timestamp': s.get('timestamp', '')})
            if prev:
                edges.append({'from': prev, 'to': nid})
            prev = nid
        return jsonify({'id': cid, 'name': c.get('name'), 'nodes': nodes, 'edges': edges})

    @app.route('/api/chains/<cid>/steps', methods=['POST'])
    def chain_add_step(cid):
        c = G.get('_chains', {}).get(cid)
        if not c:
            return jsonify({'error': '不存在'}), 404
        d = request.get_json(silent=True) or {}
        step = {'action': d.get('action', ''), 'target': d.get('target', ''),
                'result': d.get('result', ''), 'status': d.get('status', 'done'),
                'timestamp': _now()}
        c.setdefault('steps', []).append(step)
        _audit('chain_step', f'攻击链 {cid} 新增步骤：{step["action"][:40]}')
        return jsonify(step), 201

    # ── v4.2.0：攻击链自动构建（真实扫描证据 → DAG；无工具执行拒绝生成）──────
    @app.route('/api/chains/auto-build', methods=['POST'])
    def chain_auto_build():
        import chain_builder
        d = request.get_json(silent=True) or {}
        sid = d.get('scan_id', '')
        scan = scan_engine.get_scan(sid)
        if not scan:
            return jsonify({'error': '扫描不存在'}), 404
        vulns = scan_engine.get_vulnerabilities(scan_id=sid)
        chain, err = chain_builder.build_and_store(scan, vulns, G.get('_chains', {}))
        if err:
            return jsonify({'error': err}), 400
        _audit('chain_auto_build', f'手动触发自动构建攻击链 {chain["id"]}'
                                   f'（{len(chain["graph"]["nodes"])} 节点）')
        return jsonify(chain), 201

    @app.route('/api/chains/<cid>/steps/<int:idx>', methods=['PUT'])
    def chain_update_step(cid, idx):
        c = G.get('_chains', {}).get(cid)
        if not c:
            return jsonify({'error': '不存在'}), 404
        steps = c.get('steps', [])
        if idx >= len(steps):
            return jsonify({'error': '步骤不存在'}), 404
        d = request.get_json(silent=True) or {}
        steps[idx].update({k: d[k] for k in ('action', 'target', 'result', 'status') if k in d})
        return jsonify(steps[idx])

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # AI 多智能体编排
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    @app.route('/api/ai/orchestrate', methods=['POST'])
    def ai_orchestrate():
        d = request.get_json(silent=True) or {}
        goal = d.get('goal', '')
        mode = d.get('mode', scan_engine.get_settings().get('ai_mode', 'single'))
        if not goal:
            return jsonify({'error': '目标不能为空'}), 400
        result = ai_analyst.orchestrate(goal, mode)
        # v3.4：编排调用计入单个对话（与 /api/ai/analyze 同会话可聚合）
        if result.get('usage'):
            u = result['usage']
            conv_id = d.get('conversation_id') or f'conv_{_uid()}'
            token_mod.LEDGER.record('conversation', conv_id, goal[:40],
                                    result.get('model', 'unknown'),
                                    u.get('prompt_tokens', 0), u.get('completion_tokens', 0),
                                    note=f'编排模式 {mode}')
            result['conversation_id'] = conv_id
        _audit('ai_orchestrate', f'AI 编排（{mode}）：{goal[:60]}')
        return jsonify(result)

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # Agent 工具调用循环（v3.5：AI 通过 function calling 驱动平台工具）
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    @app.route('/api/ai/agent', methods=['POST'])
    def ai_agent():
        d = request.get_json(silent=True) or {}
        goal = d.get('goal', '')
        max_iters = min(int(d.get('max_iters', 20)), 40)  # v4.2.0：工具集扩充后放宽轮次
        if not goal:
            return jsonify({'error': '目标不能为空'}), 400

        def _run_scan_sync(target, profile='quick_recon'):
            try:
                sid = scan_engine.create_scan(target, profile)
                scan_engine.run_scan(sid)
                s = scan_engine.get_scan(sid) or {}
                n_hosts = len(s.get('hosts', []))
                n_vulns = len(s.get('vuln_ids', []))
                return (f'扫描 {sid} 完成：{s.get("profile_name","")}，主机 {n_hosts} 台，'
                        f'漏洞 {n_vulns} 个，风险评分 {s.get("risk_score", 0)}/10')
            except Exception as e:
                return f'扫描启动异常：{type(e).__name__}'

        def _get_scan(scan_id):
            s = scan_engine.get_scan(scan_id)
            if not s:
                return '扫描不存在'
            return (f'目标 {s.get("target")}，状态 {s.get("status")}，'
                    f'主机 {len(s.get("hosts", []))} 台，漏洞 {len(s.get("vuln_ids", []))} 个，'
                    f'风险 {s.get("risk_score", 0)}/10')

        def _create_report(scan_id):
            s = scan_engine.get_scan(scan_id)
            if not s:
                return '扫描不存在'
            r = ai_analyst.generate_report(s)
            return (r.get('report', '') or '')[:1000]

        # v4.2.0：边渗透边记录工具（事实黑板双写 + 漏洞记录）
        def _upsert_fact(**params):
            proj = G.get('_projects', {})
            pids = list(proj.keys())
            if not pids:
                return '项目黑板不可用：暂无项目（事实保留在本次会话结果中）'
            p = proj[pids[0]]  # 绑定最近项目（正式版按会话项目 ID 绑定）
            facts = p.setdefault('facts', {})
            facts[params.get('fact_key', '')] = {
                'category': params.get('category', 'note'),
                'summary': params.get('summary', ''),
                'body': params.get('body', ''),
                'updated_at': _now(),
            }
            p['updated_at'] = _now()
            _audit('project_fact', f"事实落库：{params.get('fact_key', '')}")
            return f"已写入事实 {params.get('fact_key')}（分类 {params.get('category')}）"

        def _record_vuln(**params):
            vid = _uid()
            v = {'id': vid, 'name': params.get('name', ''),
                 'cve': params.get('cve', 'AGENT-VERIFIED'),
                 'cvss': {'critical': 9.5, 'high': 7.5, 'medium': 5.0, 'low': 3.0,
                          'info': 0.0}.get(params.get('severity', 'info'), 0.0),
                 'severity': params.get('severity', 'info'),
                 'service': 'AGENT',
                 'host': params.get('target', ''),
                 'description': f"{params.get('poc', '')}（影响：{params.get('impact', '')}）",
                 'remediation': params.get('remediation', ''),
                 'status': 'confirmed', 'source': 'agent-verified',
                 'discovered_at': _now()}
            scan_engine._vulns[vid] = v
            _audit('vuln_record', f"Agent 记录已验证漏洞：{v['name'][:60]}")
            return f"已记录漏洞 {vid}（{params.get('severity')}）：{params.get('name', '')[:60]}"

        def _get_facts(**params):
            facts = []
            for p in G.get('_projects', {}).values():
                for k, f in (p.get('facts') or {}).items():
                    if params.get('category') and f.get('category') != params['category']:
                        continue
                    facts.append(f"[{k}] {f.get('category')}: {f.get('summary', '')[:120]}")
            return '事实黑板：\n' + '\n'.join(facts[:20]) if facts else '事实黑板为空'

        tool_executor = {
            'nmap_scan': _run_scan_sync,
            'list_assets': lambda: ('资产台账：' + ', '.join(
                f'{a["type"]}:{a["value"]}(覆盖{a["scan_count"]}次/漏洞{len(a.get("vuln_ids", []))}个)'
                for a in list(_assets.values())[:10]) or '空'),
            'get_scan': _get_scan,
            'create_report': _create_report,
            'upsert_project_fact': _upsert_fact,
            'record_vulnerability': _record_vuln,
            'get_facts': _get_facts,
        }
        conv_id = d.get('conversation_id') or f'conv_{_uid()}'
        # v4.3.0（M2）：透传会话 ID（外部 MCP 工具调用预算按会话计数）
        result = ai_analyst.agent_run(goal, tool_executor, max_iters=max_iters,
                                      conversation_id=conv_id)
        # Token 计入单次对话
        if result.get('usage'):
            u = result['usage']
            token_mod.LEDGER.record('conversation', conv_id, goal[:40],
                                    result.get('model', 'unknown'),
                                    u.get('prompt_tokens', 0), u.get('completion_tokens', 0),
                                    note='Agent 工具调用循环')
            result['conversation_id'] = conv_id
        _audit('ai_agent', f'Agent 执行：{goal[:60]}（{len(result.get("tool_calls", []))} 次工具调用）')
        return jsonify(result)

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # Token 用量（v3.4：按单个任务 / 单次对话维度，非全局汇总）
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    @app.route('/api/ai/tokens', methods=['GET'])
    def list_tokens():
        scope = request.args.get('scope', 'conversation')
        if scope not in ('conversation', 'task'):
            return jsonify({'error': 'scope 必须为 conversation 或 task'}), 400
        return jsonify(token_mod.LEDGER.by_scope(scope))

    @app.route('/api/ai/tokens/stats', methods=['GET'])
    def token_stats():
        return jsonify(token_mod.LEDGER.stats())

    @app.route('/api/ai/tokens/<scope_id>', methods=['GET'])
    def token_detail(scope_id):
        rows = token_mod.LEDGER.detail(scope_id)
        if not rows:
            return jsonify({'error': '无记录'}), 404
        total = sum(r['total_tokens'] for r in rows)
        return jsonify({
            'scope_id': scope_id,
            'records': rows,
            'total_tokens': total,
            'prompt_tokens': sum(r['prompt_tokens'] for r in rows),
            'completion_tokens': sum(r['completion_tokens'] for r in rows),
        })

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # 报告导出
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    @app.route('/api/ai/report/<scan_id>/export', methods=['GET'])
    def export_report(scan_id):
        s = scan_engine.get_scan(scan_id)
        if not s:
            return jsonify({'error': '扫描不存在'}), 404
        fmt = request.args.get('format', 'markdown')
        gen = ai_analyst.generate_report(s)
        report = gen.get('report', '')
        # v3.4：导出报告同样计入该任务 Token
        if gen.get('usage'):
            u = gen['usage']
            token_mod.LEDGER.record('task', scan_id, f'报告导出 {scan_id}',
                                    gen.get('model', 'unknown'),
                                    u.get('prompt_tokens', 0), u.get('completion_tokens', 0),
                                    note=f'导出格式 {fmt}')
        title = f'LinkSec·AutoTest AI 渗透测试报告 — {s.get("target", "")}'
        if fmt == 'html':
            import html as _html
            body = ('<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">'
                    '<title>渗透测试报告</title><style>body{font-family:sans-serif;max-width:820px;margin:24px auto;line-height:1.7}'
                    'pre{white-space:pre-wrap;background:#f6f8fa;padding:16px;border-radius:8px}</style></head>'
                    f'<body><pre>{_html.escape(report)}</pre></body></html>')
            return Response(body, mimetype='text/html', headers={
                'Content-Disposition': f'attachment; filename=report_{scan_id}.html'})
        if fmt == 'docx':
            # v3.10：Word 导出（python-docx）
            from report_export import to_docx
            try:
                data = to_docx(report, title)
            except Exception as e:
                print(f'[report] docx 生成失败：{e}')
                return jsonify({'error': 'Word 生成失败，请检查服务器依赖'}), 500
            return Response(data, mimetype='application/vnd.openxmlformats-officedocument.wordprocessingml.document', headers={
                'Content-Disposition': f'attachment; filename=report_{scan_id}.docx'})
        if fmt == 'pdf':
            # v3.10：PDF 导出（reportlab）
            from report_export import to_pdf
            try:
                data = to_pdf(report, title)
            except Exception as e:
                print(f'[report] pdf 生成失败：{e}')
                return jsonify({'error': 'PDF 生成失败，请检查服务器依赖'}), 500
            return Response(data, mimetype='application/pdf', headers={
                'Content-Disposition': f'attachment; filename=report_{scan_id}.pdf'})
        return Response(report, mimetype='text/markdown', headers={
            'Content-Disposition': f'attachment; filename=report_{scan_id}.md'})

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # 报告预览（v3.10）
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    @app.route('/api/ai/report/<scan_id>/preview', methods=['GET'])
    def preview_report(scan_id):
        s = scan_engine.get_scan(scan_id)
        if not s:
            return jsonify({'error': '扫描不存在'}), 404
        report = ai_analyst.generate_report(s).get('report', '')
        # 简单的 markdown → 结构化预览（前端渲染）
        from report_export import md_to_blocks
        return jsonify({
            'scan_id': scan_id,
            'target': s.get('target', ''),
            'risk_score': s.get('risk_score', 0),
            'blocks': md_to_blocks(report),
            'raw': report,
        })

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # 存储信息
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    @app.route('/api/storage/info', methods=['GET'])
    def storage_info():
        return jsonify({'db_path': storage.path, 'stores': sorted(storage._stores.keys())})

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # 工具巡检中心（v3.10：自动检测缺失工具并修复/下载）
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    @app.route('/api/tools/status', methods=['GET'])
    def tools_status():
        import tools_center
        results = tools_center.scan_all()
        return jsonify({
            'total': len(results),
            'available': sum(1 for r in results if r['available']),
            'missing': [r for r in results if not r['available']],
            'tools': results,
        })

    @app.route('/api/tools/check', methods=['POST'])
    def tools_check():
        import tools_center
        results = tools_center.scan_all()
        _audit('tool_check', f'工具巡检：{sum(1 for r in results if r["available"])}/{len(results)} 可用')
        return jsonify({
            'total': len(results),
            'available': sum(1 for r in results if r['available']),
            'missing': [r for r in results if not r['available']],
            'tools': results,
        })

    @app.route('/api/tools/install', methods=['POST'])
    def tools_install():
        import tools_center
        d = request.get_json(silent=True) or {}
        tool = d.get('tool', '').strip()
        if tool not in tools_center.TOOL_DEFS:
            return jsonify({'error': '未知工具'}), 400
        ok, msg = tools_center.try_install(tool)
        _audit('tool_install', f'工具安装 {tool}：{"成功" if ok else "失败/未执行"} — {msg[:80]}')
        return jsonify({'tool': tool, 'ok': ok, 'message': msg,
                        'install_cmd': tools_center.install_cmd(tool)})

    # v3.13：自动修复全部缺失工具（一键修复）
    @app.route('/api/tools/repair-all', methods=['POST'])
    def tools_repair_all():
        import tools_center
        report = tools_center.repair_all()
        _audit('tool_repair_all',
               f'批量修复：{len(report["repaired"])}/{report["total"]} 成功，失败 {len(report["failed"])}')
        return jsonify(report)

    @app.route('/api/tools/install-cmd', methods=['GET'])
    def tools_install_cmd():
        import tools_center
        return jsonify({t: tools_center.install_cmd(t) for t in tools_center.TOOL_DEFS})

    storage.start_autosave(interval=10)
    storage.save()
    import atexit
    atexit.register(storage.save)

    # 暴露给 app.py（可选扩展）
    app.ext_v3 = {
        'storage': storage, 'rbac': rbac, 'assets': asset_store,
        'approvals': approvals, 'channels': _bot_channels,
        'components': comp_store,
        'save': storage.save,
    }
    print('[ext_v3] v3.3 扩展模块已加载：资产管理 / 组件管理 / RBAC / 审批 / 机器人 / SQLite 持久化 / AI 编排 / Token 用量统计')
    return app.ext_v3
