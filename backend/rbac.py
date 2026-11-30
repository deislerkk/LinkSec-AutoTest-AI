# -*- coding: utf-8 -*-
"""
LinkSec·AutoTest AI — 平台 RBAC
多用户、系统角色（admin/operator/viewer）、登录令牌、权限校验。

权限模型：
    admin    — 全部权限（含用户/角色/机器人通道/审批管理）
    operator — 安全运营写权限（扫描/漏洞/资产/攻击链/C2/WebShell/终端/知识/技能/任务/报告）
    viewer   — 只读（所有 GET）
"""
import hashlib
import re
import secrets
import time
from functools import wraps

from flask import g, jsonify, request
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

ROLE_PERMS = {
    'admin': {'*'},
    'operator': {
        'scan:write', 'vuln:write', 'asset:write', 'chain:write', 'c2:write',
        'webshell:write', 'terminal:write', 'knowledge:write', 'skill:write',
        'task:write', 'bot:write', 'approval:write', 'report:write',
        'project:write',
    },
    'viewer': set(),
}
ROLE_NAMES = {'admin': '管理员', 'operator': '操作员', 'viewer': '观察员'}
# v3.11：权限目录（自定义角色的可选权限集合，GET /api/roles/catalog 暴露给前端）
PERM_CATALOG = {
    'scan:write': '扫描任务', 'vuln:write': '漏洞管理', 'asset:write': '资产管理',
    'chain:write': '攻击链', 'project:write': '项目管理', 'report:write': '报告/AI 分析',
    'c2:write': 'C2 框架', 'webshell:write': 'WebShell', 'terminal:write': '终端',
    'knowledge:write': '知识库', 'skill:write': '技能包', 'task:write': '任务管理',
    'bot:write': '机器人/通知', 'approval:write': '审批中心',
    'users:write': '用户管理', 'roles:write': '角色管理', 'agent:write': '智能体管理',
    'settings:write': '系统设置',
}
# 与「角色」同名的资源写权限（viewer 全部只读）
RESOURCE_WRITE = {
    'projects': 'project:write', 'scans': 'scan:write', 'vulnerabilities': 'vuln:write',
    'assets': 'asset:write', 'chains': 'chain:write', 'c2': 'c2:write',
    'webshells': 'webshell:write', 'terminal': 'terminal:write',
    'knowledge': 'knowledge:write', 'skills': 'skill:write',
    'tasks': 'task:write', 'bots': 'bot:write', 'approvals': 'approval:write',
    'ai': 'report:write', 'notifications': 'bot:write',
}
ADMIN_ONLY_RES = {'users', 'roles'}


# ── 密码哈希（v3.5：scrypt 内存难哈希，替代 SHA-256+短盐）───────────────────
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 14, 8, 1


def _hash_scrypt(pwd, salt_hex):
    return hashlib.scrypt(pwd.encode('utf-8'), salt=bytes.fromhex(salt_hex),
                          n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32).hex()


def _legacy_hash(pwd, salt):
    """兼容 v3.4 及更早的 SHA-256 格式（仅用于登录校验，校验通过后自动升级）。"""
    return hashlib.sha256((salt + pwd).encode('utf-8')).hexdigest()


def _make_pwd_hash(password):
    salt = secrets.token_hex(16)
    return f'scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt}${_hash_scrypt(password, salt)}'


def _verify_pwd(password, stored):
    """校验 scrypt 格式哈希，返回 (ok, needs_upgrade)。"""
    if stored and stored.startswith('scrypt$'):
        try:
            _, n, r, p, salt, h = stored.split('$')
            calc = hashlib.scrypt(password.encode('utf-8'), salt=bytes.fromhex(salt),
                                  n=int(n), r=int(r), p=int(p), dklen=32).hex()
            return calc == h, False
        except Exception:
            return False, False
    return False, False


class RBAC:
    def __init__(self, users_store, roles_store, token_ttl=86400, secret=None):
        self.users = users_store    # dict: username -> user
        self.roles = roles_store    # dict: role -> {name, perms:[...]}
        self.token_ttl = token_ttl
        # v3.12：无状态签名 token（itsdangerous，Flask 自带依赖）。
        # 多 gunicorn worker 共享同一 secret → 同一 token 在任意 worker 均可校验，
        # 修复 KB-01 会话分裂。secret 必须跨进程一致（env LINKSEC_SECRET 或 SQLite 持久化）。
        self._serializer = URLSafeTimedSerializer(
            secret or secrets.token_hex(32), salt='linksec-token-v3.12')
        # 尽力而为的注销黑名单（无状态 token 的折衷：仅本进程生效；
        # 跨 worker 注销依赖 TTL 与改密吊销，见 CHANGELOG v3.12）
        self._revoked = set()
        self.ensure_roles()

    def ensure_roles(self):
        for r, name in ROLE_NAMES.items():
            self.roles.setdefault(r, {'id': r, 'name': name,
                                      'perms': sorted(ROLE_PERMS[r]), 'builtin': True})
        if not self.users:
            self.users['admin'] = self._mk_user('admin', 'admin123', 'admin', '系统管理员')
            self.users['admin']['must_change_password'] = True
            print('[rbac] 已创建默认管理员 admin / admin123（首次登录需修改密码）')

    def _mk_user(self, username, password, role, name=''):
        now = time.strftime('%Y-%m-%dT%H:%M:%S')
        return {
            'id': username, 'username': username, 'name': name or username,
            # v3.11：允许自定义角色（存在即有效；未知角色回退 viewer）
            'role': role if role in self.roles else 'viewer',
            'pwd': _make_pwd_hash(password),
            'must_change_password': True,
            'status': 'active', 'created_at': now, 'last_login': None,
        }

    # ── 登录 / 令牌 ─────────────────────────────────────────────────────────
    @staticmethod
    def _pv(u):
        """密码版本指纹：token 内嵌该值，改密后哈希变化 → 旧 token 全部失效。
        注意：scrypt 哈希前缀仅含参数（盐在其后），必须对完整哈希做摘要。"""
        return hashlib.sha256((u.get('pwd') or '').encode()).hexdigest()[:12]

    @staticmethod
    def _fingerprint(token):
        """令牌指纹（黑名单用，不存明文 token）。"""
        return hashlib.sha256(token.encode()).hexdigest()[:16]

    def _load(self, token):
        """校验签名与有效期，返回 payload 或 None。"""
        try:
            payload = self._serializer.loads(token, max_age=self.token_ttl)
            return payload if isinstance(payload, dict) else None
        except (BadSignature, SignatureExpired):
            return None

    def login(self, username, password):
        u = self.users.get(username)
        if not u or u.get('status') != 'active':
            return None, '用户名不存在或已禁用'
        ok, upgrade = self._check(u, password)
        if not ok:
            return None, '密码错误'
        if upgrade:
            u['pwd'] = _make_pwd_hash(password)
        token = self._serializer.dumps({'u': username, 'pv': self._pv(u)})
        u['last_login'] = time.strftime('%Y-%m-%dT%H:%M:%S')
        return token, None

    def _check(self, u, password):
        stored = u.get('pwd', '')
        if stored and stored.startswith('scrypt$'):
            return _verify_pwd(password, stored)
        # 旧格式兼容：salt 字段仍在用户记录中（v3.4 迁移场景）
        salt = u.get('salt', '')
        if salt:
            return _legacy_hash(password, salt) == stored, True
        return False, False

    def logout(self, token):
        payload = self._load(token)
        if payload:
            self._revoked.add(self._fingerprint(token))
            return True
        return False

    def resolve(self, token):
        if not token:
            return None
        payload = self._load(token)
        if not payload:
            return None
        if self._fingerprint(token) in self._revoked:
            return None
        u = self.users.get(payload.get('u'))
        if not u or u.get('status') != 'active':
            return None
        # v3.12：改密吊销——密码版本指纹不一致则拒绝旧 token
        if payload.get('pv') != self._pv(u):
            return None
        return u

    def has_perm(self, user, perm):
        if not user:
            return False
        role = self.roles.get(user.get('role'), {})
        perms = set(role.get('perms', [])) | ROLE_PERMS.get(user.get('role'), set())
        return '*' in perms or perm in perms

    # ── 用户管理 ───────────────────────────────────────────────────────────
    def create_user(self, username, password, role, name=''):
        if username in self.users:
            return None, '用户已存在'
        self.users[username] = self._mk_user(username, password, role, name)
        return self.users[username], None

    def change_password(self, username, old, new):
        u = self.users.get(username)
        if not u:
            return False, '用户不存在'
        if not new or len(new) < 8:
            return False, '新密码至少 8 位'
        ok, _ = self._check(u, old)
        if not ok:
            return False, '原密码错误'
        u.pop('salt', None)
        u['pwd'] = _make_pwd_hash(new)
        u['must_change_password'] = False
        # v3.12：改密吊销由 token 内嵌密码版本指纹（pv）实现——新哈希使旧 token 校验失败，
        # 无需（也无法）遍历进程内 token 表
        return True, None

    def delete_user(self, username, by):
        if username == 'admin':
            return False, '不能删除默认管理员'
        if username == by:
            return False, '不能删除自己'
        u = self.users.pop(username, None)
        return u is not None, None

    # ── 角色管理（v3.11：自定义角色 + 权限组合）────────────────────────────
    @staticmethod
    def _valid_role_id(rid):
        rid = (rid or '').strip().lower()
        return rid if re.match(r'^[a-z0-9_-]{2,32}$', rid) else None

    def create_role(self, rid, name, perms):
        rid = self._valid_role_id(rid)
        if not rid:
            return None, '角色 ID 需为 2-32 位小写字母/数字/下划线/连字符'
        if rid in self.roles:
            return None, '角色已存在'
        if rid in ROLE_NAMES:
            return None, '内置角色不可覆盖'
        bad = [p for p in perms if p not in PERM_CATALOG]
        if bad:
            return None, f'未知权限：{", ".join(bad)}'
        r = {'id': rid, 'name': (name or rid).strip()[:32] or rid,
             'perms': sorted(set(perms)), 'builtin': False,
             'created_at': time.strftime('%Y-%m-%dT%H:%M:%S')}
        self.roles[rid] = r
        return r, None

    def update_role(self, rid, name=None, perms=None):
        if rid in ROLE_NAMES:
            return None, '内置角色不可修改'
        r = self.roles.get(rid)
        if not r:
            return None, '角色不存在'
        if perms is not None:
            bad = [p for p in perms if p not in PERM_CATALOG]
            if bad:
                return None, f'未知权限：{", ".join(bad)}'
            r['perms'] = sorted(set(perms))
        if name is not None:
            r['name'] = (name or '').strip()[:32] or r['name']
        r['updated_at'] = time.strftime('%Y-%m-%dT%H:%M:%S')
        return r, None

    def delete_role(self, rid):
        if rid in ROLE_NAMES:
            return None, '内置角色不可删除'
        if any(u.get('role') == rid for u in self.users.values()):
            return None, '仍有用户使用该角色，请先迁移用户'
        r = self.roles.pop(rid, None)
        return (r, None) if r is not None else (None, '角色不存在')


def extract_token():
    """从 Authorization: Bearer <t> 或 ?token= 提取令牌。"""
    h = request.headers.get('Authorization', '')
    if h.startswith('Bearer '):
        return h[7:].strip()
    return request.args.get('token', '')


def make_require_perm(rbac, perm):
    def require_perm(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = rbac.resolve(extract_token())
            if not user:
                return jsonify({'error': '未登录或会话已过期'}), 401
            if not rbac.has_perm(user, perm):
                return jsonify({'error': f'无权限：{perm}（当前角色 {user.get("role")}）'}), 403
            request._user = user
            return fn(*args, **kwargs)
        return wrapper
    return require_perm


def make_auth_gate(rbac, auth_enabled_getter):
    """全局 before_request：登录保护 + 按资源/方法鉴权。返回 None 放行，否则返回响应。"""
    def gate():
        # SSE 流无事件源自动跨域问题，仍走 token 查询参数
        if request.path == '/api/auth/login' or request.path == '/api/health':
            return None
        if not request.path.startswith('/api/'):
            return None
        if not auth_enabled_getter():
            return None
        user = rbac.resolve(extract_token())
        if not user:
            return jsonify({'error': '未登录或会话已过期'}), 401
        g.user = user
        request._user = user   # 供后续钩子（如审批门）读取
        if request.method in ('GET', 'HEAD', 'OPTIONS'):
            return None  # 所有已登录角色可读
        # v3.7：作用于自身的端点（登出/改自己密码）任何已登录角色可执行
        if request.path in ('/api/auth/logout', '/api/auth/password'):
            return None
        # 写操作鉴权
        seg = request.path.split('/api/')[1].split('/')[0] if '/api/' in request.path else ''
        if seg in ADMIN_ONLY_RES:
            perm = '*'
        else:
            perm = RESOURCE_WRITE.get(seg)
        if perm is None:
            perm = '*'
        if not rbac.has_perm(user, perm):
            return jsonify({'error': f'无权限：{perm}（当前角色 {user.get("role")}）'}), 403
        return None
    return gate
