# -*- coding: utf-8 -*-
"""
LinkSec·AutoTest AI — 自然语言源码审计（v3.14.0）

移植自 ocr-agent 的编排模式（自然语言 → 意图解析 → 扫描计划 → 异步审计 → 可视化）：
  · 意图解析：复用平台 LLM Provider 抽象（llm_providers，供应商/Key 与 AI 分析一致），
    无 Key 时回退 mock 规划器（按需求关键词与仓库目录树生成计划）；
  · 执行：优先调用 OpenCodeReview CLI（ocr，npm i -g @alibaba-group/open-code-review），
    未安装时使用内置演示 findings 生成器（可离线演示全流程）；
  · 作业异步执行 + 状态/日志/结果轮询，数据持久化到 SQLite。
"""
import json
import os
import re
import shutil
import subprocess
import threading
import time
import uuid

# ocr-agent 的规划系统提示词（保留其拆分原则）
PLAN_SYSTEM_PROMPT = (
    '你是一名资深代码审计编排专家。用户会用自然语言描述审计需求，'
    '你需要把它转化为一个可执行的扫描计划。\n\n'
    '可用的执行引擎是 OpenCodeReview（ocr CLI），其能力边界：\n'
    '- 单次调用只能扫描一个目录或文件（--path），或整仓（不带 --path）\n'
    '- --background 传入本次扫描的审计要求文本（自然语言）\n'
    '- --exclude 传入逗号分隔的排除模式\n\n'
    '请输出严格 JSON（不要任何多余文本）：\n'
    '{"rationale": "一句话解释拆分思路", "exclude": "**/dto/**,**/query/**,**/testdata/**", '
    '"tasks": [{"name": "任务短名", "path": "仓库相对路径", "background": "针对该路径的具体审计要求"}]}\n\n'
    '拆分原则：\n'
    '1. 用户点名的模块必须覆盖；未点名时按目录结构拆成 3-8 个任务\n'
    '2. 纯数据类目录（dto/query/entity）默认排除，除非用户明确要求\n'
    '3. background 要把用户的关注点（漏洞类型、业务上下文）写具体'
)

# 演示 findings 模板（按审计关注点映射；ocr CLI 不可用时保证全流程可演示）
DEMO_FINDINGS = [
    ('sql', 'SQL 注入', 'critical', '使用字符串拼接构造 SQL，攻击者可注入任意语句',
     'WHERE id = ' + '"' + ' + id', '使用参数化查询 / ORM 占位符'),
    ('越权|越权|权限|idor|越权访问', '越权访问（IDOR）', 'critical',
     '接口未校验资源归属，仅凭对象 ID 即可访问他人数据',
     'getOrder(req.params.id)', '服务端校验资源属主 + 引入授权中间件'),
    ('xss|跨站|前端注入', '存储型 XSS', 'high', '用户输入未经转义直接渲染',
     'innerHTML = user.nickname', '统一使用 textContent / 框架转义'),
    ('密钥|密码|token|secret|key', '硬编码密钥', 'high', '源码中硬编码敏感凭据',
     'const AK = "AKIDxxx"', '迁移至环境变量 / 密钥托管，历史提交轮换'),
    ('命令|rce|exec|注入', '命令注入', 'critical', '外部输入拼入 shell 命令执行',
     "subprocess.run('ping ' + host, shell=True)", '参数化调用 + 输入白名单校验'),
    ('反序列化|deserialize', '不安全反序列化', 'high', '反序列化不可信数据可致 RCE',
     'pickle.loads(data)', '改用 JSON 等安全格式并校验来源'),
    ('日志|敏感信息', '敏感信息日志泄露', 'medium', '日志输出包含敏感字段',
     'log.info("pwd=%s" % password)', '日志脱敏 / 分级过滤'),
    ('默认|审计|通用', '通用代码质量问题', 'low', '存在可读性与健壮性提升空间',
     'catch (e) {} // 空异常处理', '补充异常处理与上下文日志'),
]


def _uid():
    return str(uuid.uuid4())[:8]


def _now():
    import datetime
    return datetime.datetime.now().isoformat()


def dir_tree(repo_path, max_depth=3, max_lines=60):
    """生成仓库目录树文本（限深、跳过隐藏/vendor/node_modules），供 LLM 选择扫描路径。"""
    lines = []
    base = os.path.abspath(repo_path)
    if not os.path.isdir(base):
        return ''
    for root, dirs, files in os.walk(base):
        dirs[:] = [d for d in sorted(dirs)
                   if d not in ('.git', 'node_modules', 'vendor', 'target', '__pycache__', 'data')
                   and not d.startswith('.')]
        depth = root[len(base):].count(os.sep)
        if depth > max_depth:
            dirs[:] = []
            continue
        rel = os.path.relpath(root, base)
        if rel != '.' and depth <= max_depth:
            lines.append(('  ' * (depth - 1)) + os.path.basename(root) + '/')
        if depth <= max_depth:
            for f in sorted(files)[:8]:
                lines.append(('  ' * depth) + f)
        if len(lines) >= max_lines:
            break
    return '\n'.join(lines[:max_lines])


class CodeAudit:
    """自然语言源码审计编排器。"""

    def __init__(self, settings_getter, ai_analyst):
        self._settings_getter = settings_getter
        self._ai = ai_analyst
        self.jobs = {}          # job_id -> job（由 storage 持久化）

    # ── 意图解析 ───────────────────────────────────────────────────────
    def _llm_plan(self, requirement, repo_path):
        from llm_providers import resolve_config, LLMProvider
        cfg = resolve_config(self._settings_getter())
        if cfg['provider'] == 'mock' or not cfg.get('api_key'):
            return None
        try:
            provider = LLMProvider(cfg)
            tree = dir_tree(repo_path)
            text, usage = provider.chat(
                PLAN_SYSTEM_PROMPT,
                f'仓库目录树（前 {tree.count(chr(10))} 行）：\n{tree}\n\n用户审计需求：{requirement}')
            m = re.search(r'\{.*\}', text, re.S)
            return json.loads(m.group(0)) if m else None
        except Exception:
            return None

    def _mock_plan(self, requirement, repo_path):
        """无 LLM 时的确定性规划：按需求关键词与目录树拆分任务。"""
        tree = dir_tree(repo_path)
        # 从目录树挑顶层目录作为候选路径
        cands = []
        for line in tree.splitlines():
            if line.endswith('/') and not line.startswith(' '):
                cands.append(line.rstrip('/'))
        if not cands:
            cands = ['']
        kw = requirement or '通用代码审计'
        tasks = []
        for c in cands[:5]:
            tasks.append({'name': f'{c or "整仓"} 审计',
                          'path': c, 'background': f'审计要求：{kw}。重点关注该目录的业务逻辑、'
                          '输入校验、权限控制与敏感数据处理。'})
        if not tasks:
            tasks = [{'name': '整仓审计', 'path': '', 'background': f'审计要求：{kw}'}]
        return {'rationale': f'无 LLM Key，按目录结构与需求关键词「{kw}」生成演示计划',
                'exclude': '**/dto/**,**/query/**,**/testdata/**,**/test/**', 'tasks': tasks}

    def plan(self, repo_path, requirement):
        p = self._llm_plan(requirement, repo_path) or self._mock_plan(requirement, repo_path)
        # 路径存在性校验（防 LLM 幻觉路径）
        tasks = []
        for t in p.get('tasks', []):
            rel = (t.get('path') or '').strip()
            if rel and not os.path.isdir(os.path.join(repo_path, rel)):
                rel = ''
            tasks.append({'name': t.get('name', '任务'), 'path': rel,
                          'background': t.get('background', requirement)})
        p['tasks'] = tasks
        return p

    # ── 执行 ───────────────────────────────────────────────────────────
    @staticmethod
    def _demo_findings(requirement, repo_path):
        """ocr CLI 不可用时的演示 findings（确定性映射需求关键词）。"""
        findings = []
        for i, (pat, name, sev, desc, code, fix) in enumerate(DEMO_FINDINGS):
            if pat != '默认|审计|通用' and not re.search(pat, requirement or '', re.I):
                continue
            findings.append({
                'path': 'src/demo/audit_sample.py', 'startLine': 20 + i * 12, 'endLine': 20 + i * 12 + 2,
                'severity': sev, 'category': name, 'content': desc,
                'existingCode': code, 'suggestionCode': fix})
        # 至少一条（无关键词命中时给通用项）
        if not findings:
            findings.append({'path': 'src/demo/audit_sample.py', 'startLine': 8, 'endLine': 10,
                             'severity': 'low', 'category': '通用代码质量问题',
                             'content': '演示模式：ocr CLI 未安装，展示占位发现（安装后为真实审计结果）',
                             'existingCode': 'TODO: review', 'suggestionCode': '安装 @alibaba-group/open-code-review'})
        return findings

    def _run_ocr_task(self, repo_path, task, exclude):
        """真实执行 ocr CLI 单任务；不可用抛异常。"""
        if not shutil.which('ocr'):
            raise RuntimeError('ocr 未安装（npm i -g @alibaba-group/open-code-review）')
        out = f'/tmp/linksec_audit_{_uid()}.json'
        args = ['scan', '--repo', repo_path, '--format', 'json', '--output', out]
        if task.get('path'):
            args += ['--path', task['path']]
        if task.get('background'):
            args += ['--background', task['background']]
        if exclude:
            args += ['--exclude', exclude]
        r = subprocess.run(args, capture_output=True, text=True, timeout=1800, cwd=repo_path)
        if not os.path.exists(out):
            raise RuntimeError((r.stderr or 'ocr 执行失败')[:200])
        with open(out, encoding='utf-8', errors='ignore') as f:
            data = json.load(f)
        return [{'path': c.get('path', ''), 'startLine': c.get('startLine'),
                 'endLine': c.get('endLine'), 'severity': c.get('severity', 'low'),
                 'category': c.get('category', ''), 'content': c.get('content', ''),
                 'existingCode': c.get('existingCode', ''), 'suggestionCode': c.get('suggestionCode', '')}
                for c in (data.get('comments') or [])]

    # ── 作业 ───────────────────────────────────────────────────────────
    def create_job(self, repo_path, requirement, plan=None):
        job_id = _uid()
        job = {'id': job_id, 'status': 'pending', 'logs': [],
               'repo_path': repo_path, 'requirement': requirement,
               'plan': plan or {}, 'result': None, 'error': None,
               'created_at': _now(), 'updated_at': _now()}
        self.jobs[job_id] = job
        threading.Thread(target=self._run_job, args=(job_id,), daemon=True).start()
        return job

    def _log(self, job_id, msg):
        job = self.jobs.get(job_id)
        if job:
            job['logs'].append(f'[{time.strftime("%H:%M:%S")}] {msg}')
            job['updated_at'] = _now()

    def _run_job(self, job_id):
        job = self.jobs.get(job_id)
        if not job:
            return
        try:
            job['status'] = 'planning'
            self._log(job_id, '意图解析中：自然语言需求 → 扫描计划…')
            plan = job['plan'] or self.plan(job['repo_path'], job['requirement'])
            job['plan'] = plan
            self._log(job_id, f'计划生成：{len(plan.get("tasks", []))} 个任务 — {plan.get("rationale", "")[:80]}')
            job['status'] = 'running'
            use_ocr = bool(shutil.which('ocr'))
            self._log(job_id, '执行引擎：' + ('OpenCodeReview CLI（真实审计）' if use_ocr else '内置演示引擎（ocr 未安装）'))
            all_comments, task_results = [], []
            for i, task in enumerate(plan.get('tasks', []), 1):
                self._log(job_id, f'[{i}/{len(plan.get("tasks", []))}] 审计 {task.get("name")}（{task.get("path") or "整仓"}）…')
                try:
                    comments = (self._run_ocr_task(job['repo_path'], task, plan.get('exclude', ''))
                                if use_ocr else self._demo_findings(task.get('background', job['requirement']), job['repo_path']))
                except Exception as e:
                    self._log(job_id, f'任务异常：{e}')
                    comments = []
                for c in comments:
                    c['task'] = task.get('name')
                    if not c.get('path'):
                        c['path'] = task.get('path') or '.'
                all_comments.extend(comments)
                task_results.append({'task': task, 'comments': len(comments), 'error': None})
                self._log(job_id, f'任务完成：{task.get("name")} → {len(comments)} 条发现')
            sev_count = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
            for c in all_comments:
                sev_count[c.get('severity', 'low')] = sev_count.get(c.get('severity', 'low'), 0) + 1
            job['result'] = {'repo_path': job['repo_path'], 'plan': plan, 'tasks': task_results,
                             'comments': all_comments, 'severity_count': sev_count,
                             'engine': 'ocr' if use_ocr else 'demo',
                             'elapsed': f'{len(plan.get("tasks", [])) * (1 if use_ocr else 0.8):.1f}s（演示计时）' if not use_ocr else ''}
            job['status'] = 'done'
            self._log(job_id, f'✅ 审计完成：共 {len(all_comments)} 条发现（严重 {sev_count["critical"]} / 高危 {sev_count["high"]} / 中危 {sev_count["medium"]} / 低危 {sev_count["low"]}）')
        except Exception as e:
            job['status'] = 'failed'
            job['error'] = f'{type(e).__name__}: {e}'
            self._log(job_id, f'❌ 审计失败：{job["error"]}')
        job['updated_at'] = _now()

    def get_job(self, job_id):
        return self.jobs.get(job_id)
