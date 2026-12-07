import { useMemo, useState } from "react";
import { Label, ListBox, Select } from "@heroui/react";
import { ShieldCheck } from "@gravity-ui/icons";

import {
  DataTable,
  PageContainer,
  PageHeader,
  Panel,
  SearchInput,
  TagChip,
  Toolbar,
} from "@/components/ui";
import { api } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import { useAsyncData } from "@/lib/hooks";
import { AUDIT_EVENT_LABEL } from "@/lib/labels";

interface AuditLog {
  id: string;
  /** Go 后端字段 */
  event?: string;
  created_at?: string;
  /** Python 旧后端字段（兼容） */
  action?: string;
  timestamp?: string;
  detail?: string;
  ip?: string;
}

interface AuditResponse {
  data?: AuditLog[];
  total?: number;
}

/** 补充 lib/labels 未覆盖的审计事件中文名。 */
const EVENT_LABEL: Record<string, string> = {
  ...AUDIT_EVENT_LABEL,
  user_create: "创建用户",
  user_delete: "删除用户",
  role_create: "创建角色",
  role_update: "更新角色",
  role_delete: "删除角色",
  project_create: "创建项目",
  project_fact: "记录项目事实",
  chain_create: "创建攻击链",
  chain_auto_build: "自动构建攻击链",
  asset_create: "新增资产",
  asset_import: "导入资产",
  asset_merge: "合并资产",
  component_create: "新增组件",
  component_extract: "提取组件",
  knowledge_create: "新增知识",
  skill_create: "创建技能",
  skill_execute: "执行技能",
  task_create: "创建任务",
  notification_send: "发送通知",
  bot_create: "创建机器人通道",
  bot_test: "测试机器人通道",
  bot_send: "机器人发送",
  approval_create: "发起审批",
  approval_approve: "批准审批",
  approval_deny: "驳回审批",
  c2_beacon: "C2 Beacon 上线",
  c2_command: "C2 指令下发",
  c2_payload: "生成 Payload",
  webshell_add: "登记 WebShell",
  webshell_exec: "WebShell 执行",
  terminal_exec: "终端执行",
  terminal_stream: "终端流式执行",
  vuln_record: "记录漏洞",
  mcp_tool_call: "MCP 工具调用",
  tool_install: "安装工具",
  tool_repair_all: "批量修复工具",
  ai_agent: "AI Agent 调用",
  agent_create: "创建智能体",
  agent_update: "更新智能体",
  agent_delete: "删除智能体",
  agent_toggle: "启停智能体",
  agent_run: "运行智能体",
  agent_orchestrate: "智能体编排",
  code_audit_plan: "源码审计计划",
  code_audit_job: "源码审计作业",
};

type AuditCategory =
  | "认证"
  | "用户与角色"
  | "系统设置"
  | "AI 与智能体"
  | "源码审计"
  | "审批"
  | "高风险操作"
  | "扫描与漏洞"
  | "资产与组件"
  | "项目与攻击链"
  | "通知与机器人"
  | "工具巡检"
  | "其他";

const HIGH_RISK_EVENTS = new Set([
  "c2_beacon",
  "c2_command",
  "c2_payload",
  "webshell_add",
  "webshell_exec",
  "terminal_exec",
  "terminal_stream",
]);

function categoryOf(event: string): AuditCategory {
  if (event.startsWith("auth_")) return "认证";
  if (event.startsWith("user_") || event.startsWith("role_")) return "用户与角色";
  if (event === "settings_update") return "系统设置";
  if (event.startsWith("agent_") || event === "ai_agent") return "AI 与智能体";
  if (event.startsWith("code_audit")) return "源码审计";
  if (event.startsWith("approval_")) return "审批";
  if (HIGH_RISK_EVENTS.has(event)) return "高风险操作";
  if (event.startsWith("scan_") || event.startsWith("vuln_") || event.startsWith("chain_")) return "扫描与漏洞";
  if (event.startsWith("asset_") || event.startsWith("component_")) return "资产与组件";
  if (event.startsWith("project_")) return "项目与攻击链";
  if (event.startsWith("bot_") || event === "notification_send") return "通知与机器人";
  if (event.startsWith("tool_")) return "工具巡检";
  return "其他";
}

const CATEGORY_TONE: Record<AuditCategory, "default" | "accent" | "danger" | "warning" | "success"> = {
  认证: "default",
  用户与角色: "accent",
  系统设置: "accent",
  "AI 与智能体": "accent",
  源码审计: "default",
  审批: "warning",
  高风险操作: "danger",
  扫描与漏洞: "default",
  资产与组件: "default",
  项目与攻击链: "default",
  通知与机器人: "default",
  工具巡检: "default",
  其他: "default",
};

const CATEGORY_OPTIONS: Array<AuditCategory | "all"> = [
  "all",
  "认证",
  "用户与角色",
  "系统设置",
  "AI 与智能体",
  "源码审计",
  "审批",
  "高风险操作",
  "扫描与漏洞",
  "资产与组件",
  "项目与攻击链",
  "通知与机器人",
  "工具巡检",
  "其他",
];

function eventOf(log: AuditLog): string {
  return log.event ?? log.action ?? "";
}

function timeOf(log: AuditLog): string {
  return log.created_at ?? log.timestamp ?? "";
}

export function AuditPage() {
  const [keyword, setKeyword] = useState("");
  const [category, setCategory] = useState<AuditCategory | "all">("all");

  const { data, loading, error, reload } = useAsyncData<AuditResponse>(() => api<AuditResponse>("/audit"), []);

  const logs = useMemo(() => {
    const rows = [...(data?.data ?? [])];
    return rows.sort((a, b) => timeOf(b).localeCompare(timeOf(a)));
  }, [data]);

  const filtered = useMemo(() => {
    const query = keyword.trim().toLowerCase();
    return logs.filter((log) => {
      const event = eventOf(log);
      if (category !== "all" && categoryOf(event) !== category) return false;
      if (!query) return true;
      const label = EVENT_LABEL[event] ?? event;
      return (
        label.toLowerCase().includes(query) ||
        event.toLowerCase().includes(query) ||
        (log.detail ?? "").toLowerCase().includes(query)
      );
    });
  }, [logs, keyword, category]);

  const columns = [
    {
      id: "time",
      header: "时间",
      cell: (log: AuditLog) => (
        <span className="tabular whitespace-nowrap text-xs text-muted">{fmtDateTime(timeOf(log))}</span>
      ),
    },
    {
      id: "event",
      header: "操作类型",
      isRowHeader: true,
      cell: (log: AuditLog) => {
        const event = eventOf(log);
        return (
          <span className="flex items-center gap-2">
            <TagChip tone={CATEGORY_TONE[categoryOf(event)]}>{EVENT_LABEL[event] ?? event ?? "—"}</TagChip>
            {EVENT_LABEL[event] ? (
              <span className="mono-value hidden text-[11px] text-muted xl:inline">{event}</span>
            ) : null}
          </span>
        );
      },
    },
    {
      id: "category",
      header: "分类",
      cell: (log: AuditLog) => <span className="text-xs text-muted">{categoryOf(eventOf(log))}</span>,
      className: "hidden lg:table-cell",
    },
    {
      id: "detail",
      header: "详情",
      cell: (log: AuditLog) => (
        <span className="block max-w-[560px] truncate text-sm text-foreground" title={log.detail ?? ""}>
          {log.detail || "—"}
        </span>
      ),
    },
  ];

  return (
    <PageContainer>
      <PageHeader
        actions={
          <TagChip tone="default">
            共 <span className="tabular">{data?.total ?? logs.length}</span> 条
          </TagChip>
        }
        description="操作记录与安全事件追踪（后端最多保留最近 500 条，最新在前）"
        title="审计日志"
      />

      <Panel
        description={loading ? "正在同步…" : `筛选后 ${filtered.length} 条`}
        padded={false}
        title={
          <span className="flex items-center gap-2">
            <ShieldCheck className="size-4 text-muted" />
            操作记录
          </span>
        }
      >
        <div className="border-b border-separator px-4 py-3">
          <Toolbar>
            <SearchInput
              ariaLabel="搜索审计日志"
              onChange={setKeyword}
              placeholder="搜索操作类型或详情…"
              value={keyword}
            />
            <Select
              aria-label="事件分类"
              className="w-full sm:w-44"
              selectedKey={category}
              onSelectionChange={(key) => setCategory(String(key) as AuditCategory | "all")}
            >
              <Label className="sr-only">事件分类</Label>
              <Select.Trigger>
                <Select.Value />
                <Select.Indicator />
              </Select.Trigger>
              <Select.Popover>
                <ListBox>
                  {CATEGORY_OPTIONS.map((item) => (
                    <ListBox.Item id={item} key={item} textValue={item === "all" ? "全部分类" : item}>
                      {item === "all" ? "全部分类" : item}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                  ))}
                </ListBox>
              </Select.Popover>
            </Select>
          </Toolbar>
        </div>
        <DataTable
          ariaLabel="审计日志列表"
          columns={columns}
          empty={{
            icon: <ShieldCheck className="size-5" />,
            title: "暂无审计记录",
            hint: "登录、扫描、AI 分析、设置变更等操作发生后，会在这里留下可追溯的足迹。",
          }}
          error={error}
          getRowId={(log) => log.id}
          isLoading={loading}
          onRetry={() => void reload()}
          rows={filtered}
        />
      </Panel>

      <p className="text-center text-xs text-muted">
        审计记录由后端内存 + 持久化单元维护；该页面只读，不提供删除与编辑。
      </p>
    </PageContainer>
  );
}
