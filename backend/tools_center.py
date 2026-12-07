# -*- coding: utf-8 -*-
"""
LinkSec·AutoTest AI — 渗透测试工具巡检中心（v3.10.0）
自动检测工具可用性与版本；缺失工具提供一键修复/下载（apt / go install / 官方脚本）。
"""
import os
import shutil
import subprocess

# 工具定义：name → {title, apt 包名（可选）, 安装方式, 说明}
TOOL_DEFS = {
    'nmap':       {'title': 'Nmap', 'apt': 'nmap', 'desc': '主机发现 / 端口扫描 / 服务识别 / NSE 漏洞脚本'},
    'masscan':    {'title': 'Masscan', 'apt': 'masscan', 'desc': '大规模高速端口扫描（激进模式）'},
    'nikto':      {'title': 'Nikto', 'apt': 'nikto', 'desc': 'Web 服务器漏洞扫描'},
    'hydra':      {'title': 'Hydra', 'apt': 'hydra', 'desc': '多协议弱口令爆破（SSH/FTP/RDP…）'},
    'enum4linux': {'title': 'Enum4linux', 'apt': 'enum4linux', 'desc': 'SMB / NetBIOS 服务枚举'},
    'whatweb':    {'title': 'WhatWeb', 'apt': 'whatweb', 'desc': 'Web 应用指纹识别'},
    'gobuster':   {'title': 'Gobuster', 'apt': 'gobuster', 'desc': '目录 / 子域名枚举'},
    'smbclient':  {'title': 'SMBClient', 'apt': 'smbclient', 'desc': 'SMB 连接测试'},
    'nuclei':     {'title': 'Nuclei', 'apt': 'nuclei', 'go': 'github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest',
                   'desc': '基于模板的漏洞扫描（CVE / 配置问题）'},
    'subfinder':  {'title': 'Subfinder', 'apt': 'subfinder', 'go': 'github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest',
                   'desc': '被动子域名枚举'},
    'ffuf':       {'title': 'FFuf', 'apt': 'ffuf', 'desc': 'Web 模糊测试与目录爆破'},
    'sqlmap':     {'title': 'SQLMap', 'apt': 'sqlmap', 'desc': 'SQL 注入检测与利用'},
    'curl':       {'title': 'Curl', 'apt': 'curl', 'desc': 'HTTP 请求与基础探测'},
}


def detect(tool):
    """检测单个工具：返回 {available, path, version}。"""
    path = shutil.which(tool)
    if not path:
        return {'name': tool, 'available': False, 'path': '', 'version': ''}
    version = ''
    try:
        if tool in ('nuclei', 'subfinder', 'ffuf', 'gobuster'):
            r = subprocess.run([path, '-version'], capture_output=True, text=True, timeout=10)
            version = (r.stdout or r.stderr).strip().splitlines()[0][:40] if (r.stdout or r.stderr) else ''
        elif tool in ('nmap', 'whatweb', 'nikto', 'sqlmap', 'masscan', 'hydra'):
            r = subprocess.run([path, '--version'], capture_output=True, text=True, timeout=10)
            version = (r.stdout or '').strip().splitlines()[0][:40]
        elif tool == 'enum4linux':
            r = subprocess.run([path, '-h'], capture_output=True, text=True, timeout=10)
            version = (r.stdout or '').strip().splitlines()[0][:40]
        elif tool == 'smbclient':
            r = subprocess.run([path, '--version'], capture_output=True, text=True, timeout=10)
            version = (r.stdout or '').strip().splitlines()[0][:40]
        elif tool == 'curl':
            r = subprocess.run([path, '--version'], capture_output=True, text=True, timeout=10)
            version = (r.stdout or '').strip().splitlines()[0][:40]
    except Exception:
        version = ''
    return {'name': tool, 'available': True, 'path': path, 'version': version}


def scan_all():
    """全量巡检。"""
    results = []
    for name, meta in TOOL_DEFS.items():
        d = detect(name)
        d.update({'title': meta['title'], 'desc': meta['desc'], 'def': meta})
        results.append(d)
    return results


def install_cmd(tool):
    """生成缺失工具的修复/下载命令（不执行，供巡检页展示与复制）。"""
    meta = TOOL_DEFS.get(tool)
    if not meta:
        return f'# 未知工具 {tool}'
    if meta.get('apt'):
        return f'sudo apt-get update && sudo apt-get install -y {meta["apt"]}'
    if meta.get('go'):
        return f'go install {meta["go"]}'
    return '# 请查阅官方文档安装'


def try_install(tool):
    """尽力执行安装（需要 root；非 root 时返回错误说明）。返回 (ok, message)。"""
    if detect(tool)['available']:
        return True, f'{tool} 已可用'
    if os.geteuid() != 0:
        return False, f'当前非 root，无法自动安装。请执行：{install_cmd(tool)}'
    meta = TOOL_DEFS.get(tool, {})
    try:
        if meta.get('apt'):
            r = subprocess.run(['apt-get', 'install', '-y', meta['apt']],
                               capture_output=True, text=True, timeout=300)
            ok = r.returncode == 0 and detect(tool)['available']
            return ok, (f'安装成功：{meta["apt"]}' if ok else f'apt 安装失败：{(r.stderr or "")[-120:]}')
        if meta.get('go'):
            if not shutil.which('go'):
                return False, '需要先安装 Go 环境：sudo apt-get install -y golang-go'
            r = subprocess.run(['go', 'install', meta['go']], capture_output=True, text=True, timeout=300)
            ok = r.returncode == 0 and detect(tool)['available']
            return ok, (f'go install 成功：{meta["go"]}' if ok else f'go install 失败：{(r.stderr or "")[-120:]}')
        return False, '该工具无自动安装方式，请查阅官方文档'
    except Exception as e:
        return False, f'安装异常：{type(e).__name__}'


def repair_all(progress_cb=None):
    """v3.13：自动修复全部缺失工具（逐项 try_install）。
    返回 {'repaired': [...], 'failed': [{name, reason}], 'skipped': [...], 'total': n}
    progress_cb(name, index, total) 供进度回传（预留）。"""
    missing = [d['name'] for d in scan_all() if not d['available']]
    repaired, failed = [], []
    for i, name in enumerate(missing, 1):
        if progress_cb:
            try:
                progress_cb(name, i, len(missing))
            except Exception:
                pass
        ok, msg = try_install(name)
        (repaired if ok else failed).append(
            {'name': name, 'message': msg} if ok else {'name': name, 'reason': msg})
    return {'repaired': repaired, 'failed': failed,
            'total': len(missing),
            'summary': f'修复 {len(repaired)}/{len(missing)}，失败 {len(failed)}'}
