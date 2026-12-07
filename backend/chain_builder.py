# -*- coding: utf-8 -*-
"""
LinkSec·AutoTest AI — 攻击链自动构建器（v4.2.0）

从真实扫描证据（主机/端口/服务/漏洞/工具执行记录）确定性构建攻击链 DAG：
  · 节点：入口(scan) / 主机(host) / 端口(port) / 服务(service) / 漏洞(vuln) / 利用(exploit)
  · 边：discovers / has / runs / vulnerable / enables，附权重与证据来源
  · 风险评分：漏洞 CVSS 映射到 40-100 区间
  · 防幻觉门控：无任何工具实际执行（tools_used 为空）时拒绝生成
"""
import json


def _sev_weight(severity):
    return {'critical': 90, 'high': 70, 'medium': 50, 'low': 30}.get(severity, 30)


def build_chain_from_scan(scan, vulns):
    """确定性构建攻击链。返回 (chain, err)。"""
    if not scan:
        return None, '扫描不存在'
    if not scan.get('tools_used'):
        return None, '扫描无任何工具实际执行，拒绝构建攻击链（防幻觉门控）'
    host_list = scan.get('hosts', [])
    if not host_list:
        return None, '未发现主机，无法构建攻击链'

    vuln_map = {v.get('id'): v for v in vulns}
    nodes, edges = [], []
    step_count = 0

    def add_node(kind, nid, label, meta=None):
        nonlocal step_count
        step_count += 1
        node = {'id': nid, 'kind': kind, 'label': label}
        if meta:
            node.update(meta)
        nodes.append(node)

    def add_edge(frm, to, kind, weight=1):
        edges.append({'from': frm, 'to': to, 'kind': kind, 'weight': weight})

    add_node('scan', 'scan-root', f"扫描 {scan.get('id')} · {scan.get('profile_name', '')}",
             {'target': scan.get('target'), 'tools': scan.get('tools_used')})

    for h in host_list:
        hid = f"host-{h.get('ip', '?')}"
        add_node('host', hid, f"主机 {h.get('ip')}（{h.get('hostname', '')}）",
                 {'ip': h.get('ip')})
        add_edge('scan-root', hid, 'discovers', 1)

        for p in h.get('ports', []):
            pid = f"port-{h.get('ip')}-{p.get('port')}-{p.get('proto', 'tcp')}"
            add_node('port', pid, f"{p.get('port')}/{p.get('proto', 'tcp')} 开放",
                     {'port': p.get('port'), 'proto': p.get('proto', 'tcp')})
            add_edge(hid, pid, 'has', 1)

            svc = p.get('service', '')
            if svc and svc != 'unknown':
                sid = f"svc-{pid}"
                add_node('service', sid, f"服务 {svc} {p.get('version', '')}".strip(),
                         {'service': svc, 'version': p.get('version', '')})
                add_edge(pid, sid, 'runs', 1)

    # 漏洞节点：关联到目标主机/服务；严重漏洞形成「利用」边
    for v in vulns:
        vid = f"vuln-{v.get('id')}"
        host_ip = v.get('host', '')
        target_node = next((n['id'] for n in nodes
                            if n['kind'] == 'host' and n.get('ip') == host_ip), 'scan-root')
        add_node('vuln', vid, f"{v.get('name')}（{v.get('cve', '')}）",
                 {'cvss': v.get('cvss'), 'severity': v.get('severity'), 'status': v.get('status')})
        add_edge(target_node, vid, 'vulnerable', 3)
        if v.get('status') in ('exploited', 'exploit_confirmed', 'confirmed'):
            eid = f"exploit-{v.get('id')}"
            add_node('exploit', eid, f"利用确认：{v.get('name')}", {'cve': v.get('cve', '')})
            add_edge(vid, eid, 'enables', 2)

    # 风险评分：漏洞等级映射 40-100
    risk = 40
    for v in vulns:
        w = _sev_weight(v.get('severity', 'low'))
        if w > risk:
            risk = w
    steps = [{'action': n['label'], 'target': scan.get('target', ''),
              'result': '自动构建（基于真实扫描证据）',
              'timestamp': scan.get('finished_at') or scan.get('started_at')} for n in nodes]

    return {
        'name': f"自动攻击链 · {scan.get('target')} · {scan.get('profile_name', '')}",
        'scan_id': scan.get('id'),
        'status': 'verified',
        'risk_level': 'high' if risk >= 70 else 'medium' if risk >= 50 else 'low',
        'risk_score': risk,
        'auto': True,
        'steps': steps,
        'graph': {'nodes': nodes, 'edges': edges},
        'evidence': {'tools_used': scan.get('tools_used'), 'vulns': len(vulns),
                     'hosts': len(host_list)},
    }, None


def build_and_store(scan, vulns, chains):
    """构建并写入 chains 字典（key 为 chain id）。返回 (chain, err)。"""
    chain, err = build_chain_from_scan(scan, vulns)
    if err:
        return None, err
    cid = f"auto-{scan.get('id')}"
    chain['id'] = cid
    chain['created_at'] = scan.get('finished_at') or scan.get('started_at')
    chains[cid] = chain
    return chain, None


def chain_to_graph(chain):
    """图谱视图（兼容既有 /api/chains/<cid>/graph 的派生逻辑）。"""
    g = chain.get('graph')
    if g:
        return g
    # 兼容旧手动链：steps 线性转 nodes/edges
    nodes = [{'id': 'root', 'label': chain.get('name', '攻击链'), 'kind': 'chain'}]
    edges = []
    prev = 'root'
    for i, s in enumerate(chain.get('steps', [])):
        nid = f'step{i}'
        nodes.append({'id': nid, 'label': s.get('action', '步骤'), 'kind': 'step',
                      'target': s.get('target', ''), 'result': s.get('result', '')})
        edges.append({'from': prev, 'to': nid, 'kind': 'spawns'})
        prev = nid
    return {'nodes': nodes, 'edges': edges}


def scan_evidence_snapshot(scan):
    """供报告/AI 使用的扫描证据摘要（真实证据，不含推断）。"""
    return json.dumps({
        'id': scan.get('id'), 'target': scan.get('target'),
        'profile': scan.get('profile_name'), 'status': scan.get('status'),
        'hosts': scan.get('hosts'), 'tools_used': scan.get('tools_used'),
        'skipped_stages': scan.get('skipped_stages'), 'warnings': scan.get('warnings'),
        'risk_score': scan.get('risk_score'),
    }, ensure_ascii=False)
