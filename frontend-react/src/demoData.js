// 离线演示数据层：API 不可达时自动回退（demo 双击即开、无需后端）。
// 数据与产品结构同构；正式运行（后端可达）时本模块不参与。
const T = () => new Date().toISOString();

const db = {
  settings: {
    max_concurrent_scans: 3,
    timeout_seconds: 600,
    auth_enabled: true,
    approval_mode: false,
    approval_admin_bypass: false,
    c2_enabled: false,
    webshell_enabled: false,
    terminal_enabled: false,
  },
  scans: [
    {
      id: "demo1", target: "192.168.10.0/24", profile: "full_pentest", profile_name: "⚔️ 全面渗透",
      status: "completed", progress: 100, hosts: [{ip: "192.168.10.11", hostname: "DC01", ports: [{port: 445, proto: "tcp", service: "microsoft-ds", version: ""}]}],
      vuln_ids: ["v1", "v2"], risk_score: 8.6, tools_used: ["nmap-discovery", "nmap-portscan", "vuln-scan"],
      skipped_stages: [], warnings: 1, started_at: T(), finished_at: T(),
    },
  ],
  vulns: [
    {id: "v1", scan_id: "demo1", name: "MS17-010 EternalBlue SMB 远程代码执行", cve: "CVE-2017-0144", cvss: 9.8, severity: "critical", host: "192.168.10.11", status: "exploited", source: "nmap-nse", description: "SMBv1 存在缓冲区溢出，可未授权远程执行任意代码。", remediation: "应用 MS17-010 补丁，禁用 SMBv1。"},
    {id: "v2", scan_id: "demo1", name: "Log4Shell JNDI 远程代码执行", cve: "CVE-2021-44228", cvss: 10.0, severity: "critical", host: "192.168.10.22", status: "unpatched", source: "nuclei", description: "Log4j2 存在 JNDI 注入。", remediation: "升级 Log4j2 至 2.17.1+。"},
  ],
  projects: [{id: "p1", name: "某集团年度渗透测试", description: "授权范围：DMZ 区及核心网段", scope: ["192.168.10.0/24"], vuln_ids: ["v1", "v2"], status: "active", created_at: T()}],
  chains: [{id: "c1", name: "VPN 入口横向移动链", risk_level: "high", status: "verified", steps: [{action: "利用 CVE-2024-21762 获取边界主机 Shell", target: "vpn.example.com", result: "获取边界权限"}, {action: "内网发现 SMBv3 未修补主机", target: "192.168.10.11", result: "发现 EternalBlue"}]}],
  assets: [
    {id: "a1", type: "ip", value: "192.168.10.11", owner: "张三", business: "核心交易系统", risk: "high", last_scan: T()},
    {id: "a2", type: "domain", value: "vpn.example.com", owner: "王五", business: "远程办公", risk: "high", last_scan: T()},
  ],
  components: [{id: "c1", name: "microsoft-ds", version: "SMBv1", host: "192.168.10.11", port: 445, vuln_ids: ["v1"]}],
  tools: {
    total: 13, available: 11,
    tools: [
      {name: "nmap", title: "Nmap", desc: "主机发现 / 端口扫描 / 服务识别", available: true, version: "7.94"},
      {name: "nuclei", title: "Nuclei", desc: "基于模板的漏洞扫描", available: true, version: "v3.3.0"},
      {name: "subfinder", title: "Subfinder", desc: "被动子域名枚举", available: false, version: ""},
      {name: "sqlmap", title: "SQLMap", desc: "SQL 注入检测与利用", available: false, version: ""},
    ],
    missing: ["subfinder", "sqlmap"],
  },
  agents: [
    {id: "recon", name: "侦察智能体", role: "信息收集", model: "", enabled: true, builtin: true, tools: ["nmap", "masscan", "whatweb"], prompt: "负责目标资产发现、端口扫描、服务指纹识别与子域枚举。"},
    {id: "analyst", name: "分析智能体", role: "漏洞分析", model: "", enabled: true, builtin: true, tools: ["nuclei", "nikto"], prompt: "负责漏洞验证、风险定级、攻击面分析与修复建议。"},
    {id: "exploit", name: "利用智能体", role: "攻击验证", model: "", enabled: true, builtin: true, tools: ["hydra", "sqlmap"], prompt: "仅在授权范围内进行弱口令验证与漏洞利用复核。"},
    {id: "reporter", name: "报告智能体", role: "报告生成", model: "", enabled: true, builtin: true, tools: [], prompt: "五段式报告规范：Executive Summary / Findings / Timeline / Roadmap / Appendix。"},
  ],
  agentRuns: [{id: "r1", kind: "agent", agent_id: "recon", agent_name: "侦察智能体", goal: "评估 192.168.10.0/24 的暴露面", tool_calls: 1, status: "success", summary: "扫描完成：主机 12 台，风险 6.8/10", created_at: T()}],
  roles: [
    {id: "admin", name: "管理员", perms: ["*"], builtin: true},
    {id: "operator", name: "操作员", perms: ["scan:write", "vuln:write"], builtin: true},
    {id: "viewer", name: "观察员", perms: [], builtin: true},
  ],
  users: [{id: "admin", username: "admin", name: "系统管理员", role: "admin", status: "active"}],
  knowledge: [{id: "k1", title: "Log4Shell 应急手册", content: "升级 Log4j2 至 2.17.1+；临时缓解：log4j2.formatMsgNoLookups=true。", category: "漏洞利用", tags: ["CVE-2021-44228"]}],
  skills: [{id: "s1", name: "端口扫描", description: "nmap 全端口 + 服务识别技能", tools: ["nmap"], steps: ["nmap -sS -p- --min-rate 5000"], enabled: true}],
  tasks: [{id: "t1", title: "修复 EternalBlue 主机", priority: "high", status: "pending", due: "2026-12-07"}],
  notifications: [{id: "n1", type: "info", title: "扫描完成", message: "192.168.10.0/24 扫描已完成，发现 2 个漏洞", channel: "system", sent_at: T()}],
  bots: [],
  approvals: [],
  audit: [{id: "au1", event: "auth_login", detail: "用户 admin 登录", created_at: T()}],
  codeAuditJobs: [
    {
      id: "CA1", status: "done", requirement: "重点审计用户模块的越权与 SQL 注入",
      logs: ["意图解析中…", "计划生成：5 个任务", "✅ 审计完成：共 6 条发现"],
      result: {
        engine: "demo", severity_count: {critical: 2, high: 2, medium: 1, low: 1},
        comments: [
          {severity: "critical", category: "SQL 注入", content: "使用字符串拼接构造 SQL。", path: "src/order/orderService.js", startLine: 42, suggestionCode: "使用参数化查询"},
          {severity: "critical", category: "越权访问（IDOR）", content: "接口未校验资源归属。", path: "src/user/profileController.js", startLine: 118, suggestionCode: "服务端校验资源属主"},
          {severity: "high", category: "存储型 XSS", content: "用户输入未经转义直接渲染。", path: "src/web/comment.jsx", startLine: 63, suggestionCode: "统一 textContent"},
          {severity: "high", category: "硬编码密钥", content: "源码中硬编码云服务访问密钥。", path: "src/config/sdk.js", startLine: 17, suggestionCode: "迁移至密钥托管"},
          {severity: "medium", category: "敏感信息日志泄露", content: "日志输出包含明文密码。", path: "src/auth/loginService.js", startLine: 88, suggestionCode: "日志脱敏"},
          {severity: "low", category: "通用代码质量", content: "空异常捕获。", path: "src/util/fetcher.js", startLine: 31, suggestionCode: "补充异常处理"},
        ],
      },
    },
  ],
};

function demoRespond(path, method, body) {
  const ok = (d) => ({status: 200, body: d});
  if (path === "/api/auth/login" && method === "POST") {
    return ok({token: "demo-token", must_change_password: false, user: db.users[0]});
  }
  if (path === "/api/auth/me") return ok(db.users[0]);
  if (path === "/api/settings") return method === "GET" ? ok(db.settings) : ok({ok: true});
  if (path === "/api/dashboard") {
    const by = {critical: 0, high: 0, medium: 0, low: 0};
    db.vulns.forEach((v) => by[v.severity]++);
    return ok({by_severity: by, total_vulns: db.vulns.length, total_scans: db.scans.length, running_scans: 0, tools_available: 11});
  }
  if (path === "/api/scans" && method === "GET") return ok(db.scans);
  if (path === "/api/vulnerabilities") return ok({data: db.vulns, total: db.vulns.length});
  if (path === "/api/projects" && method === "GET") return ok(db.projects);
  if (path === "/api/chains" && method === "GET") return ok(db.chains);
  if (path === "/api/assets" && method === "GET") return ok({data: db.assets, total: db.assets.length});
  if (path === "/api/assets/stats") return ok({total: db.assets.length, by_type: {ip: 1, domain: 1}, by_risk: {high: 2}});
  if (path === "/api/components" && method === "GET") return ok(db.components);
  if (path === "/api/components/stats") return ok({total: db.components.length, with_vulns: 1, by_host: {}});
  if (path === "/api/tools/status") return ok(db.tools);
  if (path === "/api/agents" && method === "GET") return ok(db.agents);
  if (path === "/api/agents/runs") return ok(db.agentRuns);
  if (path === "/api/agents/orchestrate" && method === "POST") {
    return ok({success: true, mode: body?.mode || "supervisor", agents: db.agents.filter((a) => a.enabled).map((a) => a.name), parts: db.agents.filter((a) => a.enabled).map((a) => ({expert: `${a.name}（${a.role}）`, output: `已按「${a.role}」职责完成分工分析。`})), summary: "综合智能体分工结论：按 P0/P1/P2 分级处置。"});
  }
  if (path.startsWith("/api/agents/") && path.endsWith("/run")) {
    const aid = path.split("/")[3];
    return ok({success: true, agent: aid, tool_calls: [], analysis: `已按智能体职责完成分析（离线演示模式）。`, tools_whitelist: []});
  }
  if (path === "/api/roles") return ok(db.roles);
  if (path === "/api/users") return ok(db.users);
  if (path === "/api/knowledge" && method === "GET") return ok(db.knowledge);
  if (path === "/api/skills" && method === "GET") return ok(db.skills);
  if (path === "/api/tasks" && method === "GET") return ok(db.tasks);
  if (path === "/api/notifications" && method === "GET") return ok(db.notifications);
  if (path === "/api/bots/channels") return ok(db.bots);
  if (path === "/api/bots/types") return ok([{id: "webhook", name: "通用 Webhook"}]);
  if (path === "/api/approvals") return ok(db.approvals);
  if (path === "/api/audit") return ok({data: db.audit, total: db.audit.length});
  if (path === "/api/ai/tokens") return ok([]);
  if (path === "/api/ai/tokens/stats") return ok({conversations: 0, tasks: 0, records: 0});
  if (path === "/api/code-audit/jobs" && method === "GET") return ok(db.codeAuditJobs);
  if (path === "/api/code-audit/jobs" && method === "POST") return ok({job_id: "CA1", status: "running"});
  if (path.startsWith("/api/code-audit/jobs/")) return ok(db.codeAuditJobs[0]);
  if (path === "/api/code-audit/plan" && method === "POST") {
    return ok({plan: {rationale: "离线演示：按目录结构拆分任务", exclude: "**/dto/**", tasks: [{name: "用户模块审计", path: "src/user", background: body?.requirement || ""}]}, tree: "src/\n  user/\n  order/"});
  }
  if (path === "/api/ai/orchestrate" && method === "POST") {
    return ok({success: true, mode: body?.mode || "single", parts: [{expert: "分析智能体", output: "（离线演示）已按目标完成风险分析，建议优先处置边界 CVE。"}], summary: "（离线演示）综合分析结论。"});
  }
  if (path.startsWith("/api/ai/report/") && path.endsWith("/preview")) {
    return ok({blocks: [{kind: "h1", text: "渗透测试报告"}, {kind: "p", text: "（离线演示）执行摘要与关键发现。"}], total: 2});
  }
  return {status: 404, body: {error: "演示数据未覆盖该接口"}};
}

export {demoRespond};
