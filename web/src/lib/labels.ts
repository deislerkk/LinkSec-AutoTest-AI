/** 枚举 → 中文展示文案。新增页面私有映射请放在各自 feature 目录内。 */

export const SEVERITY_LABEL: Record<string, string> = {
  critical: "严重",
  high: "高危",
  medium: "中危",
  low: "低危",
  info: "信息",
};

export const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"] as const;

export const SCAN_STATUS_LABEL: Record<string, string> = {
  pending: "排队中",
  running: "进行中",
  completed: "已完成",
  completed_with_warnings: "完成（有警告）",
  stopped: "已停止",
  interrupted: "已中断",
  error: "出错",
  failed: "失败",
};

export const TASK_STATUS_LABEL: Record<string, string> = {
  pending: "待处理",
  running: "进行中",
  done: "已完成",
  failed: "失败",
  interrupted: "已中断",
  cancelled: "已取消",
};

export const VULN_FLOW_LABEL: Record<string, string> = {
  detected: "已检测",
  confirmed: "已确认",
  exploited: "已验证利用",
  remediated: "已修复",
};

export const VULN_STATUS_LABEL: Record<string, string> = {
  detected: "已检测",
  confirmed: "已确认",
  exploit_confirmed: "已验证利用",
  unpatched: "未修补",
  remediated: "已修复",
  false_positive: "误报",
};

export const APPROVAL_STATUS_LABEL: Record<string, string> = {
  pending: "待审批",
  approved: "已批准",
  executed: "已执行",
  denied: "已拒绝",
  failed: "执行失败",
};

export const ROLE_LABEL: Record<string, string> = {
  admin: "管理员",
  operator: "操作员",
  viewer: "观察员",
};

export const SCAN_PROFILE_LABEL: Record<string, string> = {
  quick_recon: "快速侦察",
  full_pentest: "全面渗透",
  aggressive: "激进模式",
  stealth: "隐匿模式",
  web_app_audit: "Web 应用审计",
};

export const STAGE_LABEL: Record<string, string> = {
  discovery: "主机发现",
  port_scan: "端口扫描",
  service_enum: "服务枚举",
  vuln_scan: "漏洞扫描",
  web_scan: "Web 扫描",
  brute_force: "弱口令爆破",
  ai_analysis: "AI 分析",
  report: "报告生成",
};

export const SCAN_STAGE_ORDER = [
  "discovery",
  "port_scan",
  "service_enum",
  "vuln_scan",
  "web_scan",
  "ai_analysis",
  "report",
] as const;

export const COMPONENT_TYPE_LABEL: Record<string, string> = {
  web_server: "Web 服务器",
  middleware: "中间件",
  framework: "框架",
  database: "数据库",
  library: "组件库",
  os: "操作系统",
  device: "网络设备",
  other: "其他",
};

export const RISK_LABEL: Record<string, string> = {
  high: "高风险",
  medium: "中风险",
  low: "低风险",
  unknown: "未知",
};

export const ASSET_TYPE_LABEL: Record<string, string> = {
  domain: "域名",
  ip: "IP",
  url: "URL",
  host: "主机",
  service: "服务端口",
  other: "其他",
};

export const LLM_PROVIDER_LABEL: Record<string, string> = {
  glm: "GLM（智谱）",
  zai: "Z.ai",
  deepseek: "DeepSeek",
  kimi: "Kimi（月之暗面）",
  qwen: "通义千问",
  openai: "OpenAI",
  anthropic: "Anthropic",
  openai_compatible: "自定义（OpenAI 兼容）",
};

export const AI_MODE_LABEL: Record<string, string> = {
  single: "单智能体",
  deep: "深度分析",
  plan_execute: "计划-执行",
  supervisor: "监督者编排",
};

export const BOT_TYPE_LABEL: Record<string, string> = {
  wecom: "企业微信",
  dingtalk: "钉钉",
  feishu: "飞书",
  slack: "Slack",
  telegram: "Telegram",
  qq: "QQ",
  webhook: "通用 Webhook",
};

export const AUDIT_EVENT_LABEL: Record<string, string> = {
  auth_login: "登录",
  auth_logout: "登出",
  auth_password: "修改密码",
  settings_update: "更新设置",
  scan_create: "创建扫描",
  scan_stop: "停止扫描",
  vuln_status: "更新漏洞状态",
  approval_request: "发起审批",
  approval_approve: "批准",
  approval_deny: "拒绝",
  c2_command: "C2 指令",
  webshell_exec: "WebShell 执行",
  terminal_exec: "终端执行",
};

export function labelOf(map: Record<string, string>, value: string | undefined | null): string {
  if (!value) return "—";
  return map[value] ?? value;
}
