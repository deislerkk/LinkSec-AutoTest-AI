import { useEffect, useMemo, useState } from "react";
import {
  Button,
  Checkbox,
  CheckboxGroup,
  Input,
  Label,
  ListBox,
  Select,
  Tabs,
  TextArea,
  TextField,
  toast,
} from "@heroui/react";
import {
  ArrowRotateLeft,
  FaceRobot,
  PaperPlane,
  Pencil,
  Play,
  Plus,
  TrashBin,
  TriangleExclamation,
} from "@gravity-ui/icons";

import {
  ConfirmDialog,
  DataTable,
  EmptyState,
  IdentityCell,
  ModalShell,
  PageContainer,
  PageHeader,
  Panel,
  TagChip,
} from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { fmtDateTime } from "@/lib/format";
import { useAsyncData } from "@/lib/hooks";
import { useShellData } from "@/lib/shell-data";

interface Agent {
  id: string;
  name: string;
  role?: string;
  model?: string;
  prompt?: string;
  tools?: string[];
  builtin?: boolean;
  enabled?: boolean;
  created_at?: string;
  updated_at?: string;
  tpl_ver?: number;
}

interface AgentRun {
  id: string;
  kind?: string;
  agent_id?: string;
  agent_name?: string;
  goal?: string;
  status?: string;
  summary?: string;
  tool_calls?: number;
  created_at?: string;
}

interface AgentToolCall {
  tool?: string;
  params?: unknown;
  result?: string;
}

interface AgentRunResult {
  success?: boolean;
  iterations?: number;
  tool_calls?: AgentToolCall[];
  analysis?: string;
  error?: string;
  agent?: string;
  tools_whitelist?: string[];
}

interface OrchestratePart {
  expert?: string;
  output?: string;
}

interface OrchestrateResult {
  success?: boolean;
  mode?: string;
  goal?: string;
  agents?: string[];
  parts?: OrchestratePart[];
  summary?: string;
}

type AgentTab = "list" | "orch" | "runs";

interface AgentsBundle {
  agents: Agent[];
  runs: AgentRun[];
}

const AGENT_TOOLS = [
  "nmap",
  "masscan",
  "nikto",
  "hydra",
  "enum4linux",
  "whatweb",
  "gobuster",
  "smbclient",
  "nuclei",
  "subfinder",
  "ffuf",
  "sqlmap",
  "curl",
];

const ORCH_MODES: Array<{ key: string; label: string }> = [
  { key: "single", label: "单智能体" },
  { key: "deep", label: "深度模式" },
  { key: "plan-execute", label: "计划-执行" },
  { key: "supervisor", label: "监督模式" },
];

const ORCH_MODE_LABEL: Record<string, string> = {
  single: "单智能体",
  deep: "深度模式",
  "plan-execute": "计划-执行",
  supervisor: "监督模式",
};

const RUN_KIND_LABEL: Record<string, string> = {
  agent: "单智能体",
  orchestrate: "编排中心",
};

const BUILTIN_ORDER = ["recon", "analyst", "exploit", "reporter"];

function sortAgents(agents: Agent[]): Agent[] {
  return [...agents].sort((a, b) => {
    const ai = BUILTIN_ORDER.indexOf(a.id);
    const bi = BUILTIN_ORDER.indexOf(b.id);
    if (ai !== -1 || bi !== -1) {
      if (ai === -1) return 1;
      if (bi === -1) return -1;
      return ai - bi;
    }
    if (Boolean(a.builtin) !== Boolean(b.builtin)) return a.builtin ? -1 : 1;
    return a.name.localeCompare(b.name, "zh-CN");
  });
}

function sortRuns(runs: AgentRun[]): AgentRun[] {
  return [...runs].sort((a, b) => (b.created_at ?? "").localeCompare(a.created_at ?? ""));
}

type AgentFormState = { mode: "create" } | { mode: "edit"; agent: Agent } | null;

type RunPhase = "form" | "running" | "result";

export function AgentsPage() {
  const { user } = useAuth();
  const { refresh: refreshShell } = useShellData();
  const canWrite = user?.role === "admin";

  const { data, loading, error, reload } = useAsyncData<AgentsBundle>(async () => {
    const [agents, runs] = await Promise.all([api<Agent[]>("/agents"), api<AgentRun[]>("/agents/runs")]);
    return { agents: sortAgents(agents), runs: sortRuns(runs) };
  }, []);

  const [tab, setTab] = useState<AgentTab>("list");
  const [agentForm, setAgentForm] = useState<AgentFormState>(null);
  const [deletingAgent, setDeletingAgent] = useState<Agent | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);

  // 表单字段
  const [formId, setFormId] = useState("");
  const [formName, setFormName] = useState("");
  const [formRole, setFormRole] = useState("");
  const [formModel, setFormModel] = useState("");
  const [formPrompt, setFormPrompt] = useState("");
  const [formTools, setFormTools] = useState<string[]>([]);

  // 运行单智能体
  const [runAgent, setRunAgent] = useState<Agent | null>(null);
  const [runPhase, setRunPhase] = useState<RunPhase>("form");
  const [runGoal, setRunGoal] = useState("");
  const [runResult, setRunResult] = useState<AgentRunResult | null>(null);
  const [runError, setRunError] = useState<string | null>(null);

  // 编排中心
  const [orchGoal, setOrchGoal] = useState("");
  const [orchMode, setOrchMode] = useState("supervisor");
  const [orchAgentIds, setOrchAgentIds] = useState<string[]>([]);
  const [orchestrating, setOrchestrating] = useState(false);
  const [orchResult, setOrchResult] = useState<OrchestrateResult | null>(null);
  const [orchError, setOrchError] = useState<string | null>(null);

  const agents = data?.agents ?? [];
  const runs = data?.runs ?? [];
  const enabledAgents = useMemo(() => agents.filter((agent) => agent.enabled), [agents]);

  useEffect(() => {
    if (!data) return;
    setOrchAgentIds((prev) => (prev.length ? prev : data.agents.filter((agent) => agent.enabled).map((agent) => agent.id)));
  }, [data]);

  const reloadAll = async () => {
    await reload(true);
    void refreshShell();
  };

  const openCreate = () => {
    setFormId("");
    setFormName("");
    setFormRole("");
    setFormModel("");
    setFormPrompt("");
    setFormTools([]);
    setAgentForm({ mode: "create" });
  };

  const openEdit = (agent: Agent) => {
    setFormId(agent.id);
    setFormName(agent.name);
    setFormRole(agent.role ?? "");
    setFormModel(agent.model ?? "");
    setFormPrompt(agent.prompt ?? "");
    setFormTools(agent.tools ?? []);
    setAgentForm({ mode: "edit", agent });
  };

  const submitAgent = async () => {
    if (!agentForm) return;
    if (agentForm.mode === "create" && !/^[a-z0-9_-]{2,32}$/.test(formId.trim())) {
      toast.warning("智能体 ID 需为 2-32 位小写字母 / 数字 / 下划线 / 连字符");
      return;
    }
    if (!formName.trim()) {
      toast.warning("请输入智能体名称");
      return;
    }
    setSubmitting(true);
    try {
      const body = {
        name: formName.trim(),
        role: formRole.trim(),
        model: formModel.trim(),
        prompt: formPrompt.trim(),
        tools: formTools,
      };
      if (agentForm.mode === "create") {
        await api("/agents", { method: "POST", body: { ...body, id: formId.trim() } });
        toast.success("智能体已创建");
      } else {
        await api(`/agents/${encodeURIComponent(agentForm.agent.id)}`, { method: "PUT", body });
        toast.success("智能体已保存");
      }
      setAgentForm(null);
      await reloadAll();
    } catch (err) {
      toast.danger("保存智能体失败", { description: errorMessage(err) });
    } finally {
      setSubmitting(false);
    }
  };

  const toggleAgent = async (agent: Agent) => {
    setBusyId(agent.id);
    try {
      const result = await api<Agent>(`/agents/${encodeURIComponent(agent.id)}/toggle`, { method: "POST" });
      toast.info(`智能体已${result.enabled ? "启用" : "停用"}`, { description: agent.name });
      await reloadAll();
    } catch (err) {
      toast.danger("操作失败", { description: errorMessage(err) });
    } finally {
      setBusyId(null);
    }
  };

  const submitDelete = async () => {
    if (!deletingAgent) return;
    setDeleting(true);
    try {
      await api(`/agents/${encodeURIComponent(deletingAgent.id)}`, { method: "DELETE" });
      toast.success("智能体已删除", { description: deletingAgent.name });
      setDeletingAgent(null);
      await reloadAll();
    } catch (err) {
      toast.danger("删除失败", { description: errorMessage(err) });
    } finally {
      setDeleting(false);
    }
  };

  const openRun = (agent: Agent) => {
    setRunAgent(agent);
    setRunPhase("form");
    setRunGoal("");
    setRunResult(null);
    setRunError(null);
  };

  const submitRun = async () => {
    if (!runAgent) return;
    if (!runGoal.trim()) {
      toast.warning("目标不能为空");
      return;
    }
    setRunPhase("running");
    setRunError(null);
    try {
      const result = await api<AgentRunResult>(`/agents/${encodeURIComponent(runAgent.id)}/run`, {
        method: "POST",
        body: { goal: runGoal.trim() },
      });
      setRunResult(result);
      setRunPhase("result");
      await reloadAll();
    } catch (err) {
      setRunError(errorMessage(err));
      setRunPhase("result");
    }
  };

  const submitOrchestrate = async () => {
    if (!orchGoal.trim()) {
      toast.warning("编排目标不能为空");
      return;
    }
    if (!orchAgentIds.length) {
      toast.warning("请至少选择一个智能体");
      return;
    }
    setOrchestrating(true);
    setOrchError(null);
    setOrchResult(null);
    try {
      const result = await api<OrchestrateResult>("/agents/orchestrate", {
        method: "POST",
        body: { goal: orchGoal.trim(), mode: orchMode, agents: orchAgentIds },
      });
      setOrchResult(result);
      await reloadAll();
    } catch (err) {
      setOrchError(errorMessage(err));
    } finally {
      setOrchestrating(false);
    }
  };

  const runColumns = [
    {
      id: "kind",
      header: "类型",
      cell: (row: AgentRun) => <TagChip tone={row.kind === "orchestrate" ? "accent" : "default"}>{RUN_KIND_LABEL[row.kind ?? ""] ?? row.kind ?? "—"}</TagChip>,
    },
    {
      id: "agent",
      header: "智能体",
      isRowHeader: true,
      cell: (row: AgentRun) => <span className="text-sm font-medium text-foreground">{row.agent_name || "—"}</span>,
    },
    {
      id: "goal",
      header: "目标",
      cell: (row: AgentRun) => (
        <span className="block max-w-[240px] truncate text-sm text-foreground" title={row.goal ?? ""}>
          {row.goal || "—"}
        </span>
      ),
    },
    {
      id: "calls",
      header: "工具调用",
      cell: (row: AgentRun) => <span className="tabular text-sm">{row.tool_calls ?? 0}</span>,
    },
    {
      id: "status",
      header: "状态",
      cell: (row: AgentRun) => (
        <TagChip tone={row.status === "success" ? "success" : "danger"}>
          {row.status === "success" ? "成功" : "失败"}
        </TagChip>
      ),
    },
    {
      id: "summary",
      header: "摘要",
      cell: (row: AgentRun) => (
        <span className="block max-w-[280px] truncate text-xs text-muted" title={row.summary ?? ""}>
          {row.summary || "—"}
        </span>
      ),
    },
    {
      id: "time",
      header: "时间",
      cell: (row: AgentRun) => (
        <span className="tabular whitespace-nowrap text-xs text-muted">{fmtDateTime(row.created_at)}</span>
      ),
    },
  ];

  return (
    <PageContainer>
      <PageHeader
        actions={
          <>
            <Button size="sm" variant="secondary" onPress={() => void reloadAll()}>
              <ArrowRotateLeft className="size-4" />
              刷新
            </Button>
            {canWrite ? (
              <Button variant="primary" onPress={openCreate}>
                <Plus className="size-4" />
                新建智能体
              </Button>
            ) : (
              <TagChip tone="default">只读（仅管理员可管理智能体）</TagChip>
            )}
          </>
        }
        description="命名智能体 · 职责与工具白名单 · 编排中心（智能体按职责自主执行并落库）"
        title="智能体管理"
      />

      <Tabs
        aria-label="智能体管理视图"
        selectedKey={tab}
        onSelectionChange={(key) => setTab(String(key) as AgentTab)}
      >
        <Tabs.ListContainer>
          <Tabs.List aria-label="智能体管理视图">
            <Tabs.Tab id="list">
              智能体列表
              <Tabs.Indicator />
            </Tabs.Tab>
            <Tabs.Tab id="orch">
              编排中心
              <Tabs.Indicator />
            </Tabs.Tab>
            <Tabs.Tab id="runs">
              执行记录
              <Tabs.Indicator />
            </Tabs.Tab>
          </Tabs.List>
        </Tabs.ListContainer>

        <Tabs.Panel className="pt-4" id="list">
          {error ? (
            <Panel padded={false} title="加载失败">
              <EmptyState
                action={
                  <Button size="sm" variant="secondary" onPress={() => void reload()}>
                    重试
                  </Button>
                }
                hint={error}
                title="智能体列表加载失败"
              />
            </Panel>
          ) : loading ? (
            <Panel padded={false} title="智能体列表">
              <p className="px-4 py-8 text-sm text-muted">加载中…</p>
            </Panel>
          ) : agents.length ? (
            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
              {agents.map((agent) => (
                <div
                  className="flex flex-col gap-3 rounded-xl border border-separator bg-surface p-4 shadow-surface"
                  key={agent.id}
                >
                  <div className="flex items-start justify-between gap-2">
                    <IdentityCell
                      description={
                        <span>
                          {agent.role || "—"}
                          {agent.model ? <span className="text-accent"> · {agent.model}</span> : null}
                        </span>
                      }
                      icon={<FaceRobot />}
                      name={agent.name}
                    />
                    <div className="flex shrink-0 flex-col items-end gap-1">
                      <TagChip tone={agent.enabled ? "success" : "default"}>{agent.enabled ? "启用" : "禁用"}</TagChip>
                      {agent.builtin ? <TagChip tone="default">内置</TagChip> : null}
                    </div>
                  </div>
                  <div className="rounded-lg border border-separator bg-default/30 px-3 py-2">
                    <p className="line-clamp-3 text-xs leading-relaxed text-muted" title={agent.prompt ?? ""}>
                      {agent.prompt || "（无系统提示词）"}
                    </p>
                  </div>
                  <div className="flex min-h-6 flex-wrap gap-1.5">
                    {agent.tools?.length ? (
                      agent.tools.map((tool) => <TagChip key={tool}>{tool}</TagChip>)
                    ) : (
                      <span className="text-xs text-muted">无工具（纯分析）</span>
                    )}
                  </div>
                  <div className="mt-auto flex flex-wrap items-center gap-1.5 border-t border-separator pt-3">
                    {canWrite ? (
                      <>
                        <Button
                          isDisabled={!agent.enabled || busyId === agent.id}
                          size="sm"
                          variant="primary"
                          onPress={() => openRun(agent)}
                        >
                          <Play className="size-3.5" />
                          运行
                        </Button>
                        <Button
                          isDisabled={busyId === agent.id}
                          size="sm"
                          variant="secondary"
                          onPress={() => void toggleAgent(agent)}
                        >
                          {agent.enabled ? "停用" : "启用"}
                        </Button>
                        <Button size="sm" variant="secondary" onPress={() => openEdit(agent)}>
                          <Pencil className="size-3.5" />
                          编辑
                        </Button>
                        {!agent.builtin ? (
                          <Button
                            isIconOnly
                            aria-label="删除智能体"
                            size="sm"
                            variant="tertiary"
                            onPress={() => setDeletingAgent(agent)}
                          >
                            <TrashBin className="size-3.5 text-danger" />
                          </Button>
                        ) : null}
                      </>
                    ) : (
                      <span className="text-xs text-muted">只读视图</span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <Panel padded={false} title="智能体列表">
              <EmptyState
                action={
                  canWrite ? (
                    <Button size="sm" variant="secondary" onPress={openCreate}>
                      新建智能体
                    </Button>
                  ) : undefined
                }
                hint="首次启动时后端会自动写入侦察 / 分析 / 利用 / 报告四个内置智能体。"
                title="暂无智能体"
              />
            </Panel>
          )}
        </Tabs.Panel>

        <Tabs.Panel className="pt-4" id="orch">
          <div className="grid gap-4 xl:grid-cols-[0.95fr_1.05fr]">
            <Panel
              description="编排中心与「AI 分析」页的多模式编排不同：这里按选中的智能体分工（演示口径，不真实执行扫描）。"
              title={
                <span className="flex items-center gap-2">
                  <PaperPlane className="size-4 text-muted" />
                  启动编排
                </span>
              }
            >
              <div className="flex flex-col gap-4">
                <TextField isDisabled={!canWrite} value={orchGoal} onChange={setOrchGoal}>
                  <Label>编排目标</Label>
                  <TextArea
                    className="min-h-[76px] w-full"
                    placeholder="如：对 192.168.10.0/24 开展完整安全评估并输出修复路线图"
                  />
                </TextField>
                <Select
                  aria-label="编排模式"
                  isDisabled={!canWrite}
                  selectedKey={orchMode}
                  onSelectionChange={(key) => setOrchMode(String(key))}
                >
                  <Label>编排模式</Label>
                  <Select.Trigger>
                    <Select.Value />
                    <Select.Indicator />
                  </Select.Trigger>
                  <Select.Popover>
                    <ListBox>
                      {ORCH_MODES.map((item) => (
                        <ListBox.Item id={item.key} key={item.key} textValue={item.label}>
                          {item.label}
                          <ListBox.ItemIndicator />
                        </ListBox.Item>
                      ))}
                    </ListBox>
                  </Select.Popover>
                </Select>
                <div>
                  <p className="mb-1.5 text-sm font-medium text-foreground">参与智能体（仅列出已启用项）</p>
                  {enabledAgents.length ? (
                    <CheckboxGroup
                      className="max-h-56 gap-2 overflow-y-auto rounded-lg border border-separator p-3"
                      isDisabled={!canWrite}
                      value={orchAgentIds}
                      onChange={setOrchAgentIds}
                    >
                      {enabledAgents.map((agent) => (
                        <Checkbox key={agent.id} value={agent.id}>
                          <Checkbox.Content>
                            <Checkbox.Control>
                              <Checkbox.Indicator />
                            </Checkbox.Control>
                            <span className="text-sm">
                              {agent.name}
                              <span className="text-xs text-muted">（{agent.role || "—"}）</span>
                            </span>
                          </Checkbox.Content>
                        </Checkbox>
                      ))}
                    </CheckboxGroup>
                  ) : (
                    <p className="text-xs text-muted">暂无启用的智能体，请先在「智能体列表」中启用。</p>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  <Button
                    isDisabled={!canWrite || orchestrating || !orchGoal.trim() || !orchAgentIds.length}
                    variant="primary"
                    onPress={() => void submitOrchestrate()}
                  >
                    <PaperPlane className="size-4" />
                    {orchestrating ? "编排中…" : "启动编排"}
                  </Button>
                  <span className="text-xs text-muted">
                    模式：{ORCH_MODE_LABEL[orchMode] ?? orchMode} · 已选 {orchAgentIds.length} 个智能体
                  </span>
                </div>
              </div>
            </Panel>

            <Panel description="按专家分组展示分工结论与监督汇总。" title="编排结果">
              {orchError ? (
                <div className="flex items-start gap-2 rounded-lg border border-danger/30 bg-danger/5 p-3 text-sm text-danger">
                  <TriangleExclamation className="mt-0.5 size-4 shrink-0" />
                  <span>{orchError}</span>
                </div>
              ) : orchestrating ? (
                <p className="text-sm text-muted">编排执行中…</p>
              ) : orchResult ? (
                <div className="flex flex-col gap-3">
                  <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
                    <TagChip tone="accent">模式 {ORCH_MODE_LABEL[orchResult.mode ?? orchMode] ?? orchResult.mode ?? orchMode}</TagChip>
                    <span>参与：{(orchResult.agents ?? []).join("、") || "—"}</span>
                  </div>
                  {(orchResult.parts ?? []).map((part, index) => (
                    <div className="rounded-lg border border-separator bg-default/30 px-3 py-2" key={`${part.expert ?? "part"}-${index}`}>
                      <p className="text-xs font-medium text-foreground">【{part.expert ?? "专家"}】</p>
                      <p className="mt-1 whitespace-pre-wrap break-words text-sm text-muted">{part.output ?? ""}</p>
                    </div>
                  ))}
                  {orchResult.summary ? (
                    <div className="rounded-lg border border-accent/30 bg-accent/5 px-3 py-2">
                      <p className="text-xs font-medium text-accent">【监督汇总】</p>
                      <p className="mt-1 whitespace-pre-wrap break-words text-sm text-foreground">{orchResult.summary}</p>
                    </div>
                  ) : null}
                </div>
              ) : (
                <EmptyState
                  hint="输入目标、选择模式与参与智能体后启动编排；结果会写入执行记录。"
                  title="尚未发起编排"
                />
              )}
            </Panel>
          </div>
        </Tabs.Panel>

        <Tabs.Panel className="pt-4" id="runs">
          <Panel
            description="单智能体运行与编排中心的结果自动落库（后端内存保留最近 100 条，接口最多返回 50 条）。"
            padded={false}
            title="执行记录"
          >
            <DataTable
              ariaLabel="智能体执行记录"
              columns={runColumns}
              empty={{
                icon: <FaceRobot className="size-5" />,
                title: "暂无执行记录",
                hint: "在「智能体列表」运行智能体或使用「编排中心」后，这里会留下执行轨迹。",
              }}
              getRowId={(row) => row.id}
              isLoading={loading}
              rows={runs}
            />
          </Panel>
        </Tabs.Panel>
      </Tabs>

      <p className="text-center text-xs text-muted">
        内置智能体随版本升级可能重置名称 / 职责 / 提示词 / 工具（tpl_ver 自愈）；单智能体运行会按工具白名单调用真实扫描引擎，请确认目标在授权范围内。
      </p>

      {/* 新建 / 编辑智能体 */}
      <ModalShell
        description="智能体 ID 创建后不可修改；工具白名单为空表示纯分析智能体。"
        footer={
          <>
            <Button isDisabled={submitting} variant="tertiary" onPress={() => setAgentForm(null)}>
              取消
            </Button>
            <Button isDisabled={submitting} variant="primary" onPress={() => void submitAgent()}>
              {submitting ? "保存中…" : "保存"}
            </Button>
          </>
        }
        isOpen={agentForm !== null}
        size="lg"
        onOpenChange={(open) => {
          if (!open) setAgentForm(null);
        }}
        title={agentForm?.mode === "edit" ? `编辑智能体 ${agentForm.agent.name}` : "新建智能体"}
      >
        <div className="flex flex-col gap-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <TextField isDisabled={agentForm?.mode === "edit"} isRequired value={formId} onChange={setFormId}>
              <Label>智能体 ID（小写字母/数字/下划线/连字符）</Label>
              <Input placeholder="如 redteam" />
            </TextField>
            <TextField isRequired value={formName} onChange={setFormName}>
              <Label>名称</Label>
              <Input placeholder="如 红队指挥" />
            </TextField>
            <TextField value={formRole} onChange={setFormRole}>
              <Label>职责（如 信息收集 / 漏洞分析）</Label>
              <Input placeholder="指挥协调" />
            </TextField>
            <TextField value={formModel} onChange={setFormModel}>
              <Label>绑定模型（留空 = 跟随系统 LLM 配置）</Label>
              <Input placeholder="如 glm-4.6 / deepseek-v3" />
            </TextField>
          </div>
          <TextField value={formPrompt} onChange={setFormPrompt}>
            <Label>系统提示词（职责与行为边界）</Label>
            <TextArea className="min-h-[72px] w-full" placeholder="你是 XX 智能体，负责…" />
          </TextField>
          <div>
            <p className="mb-1.5 text-sm font-medium text-foreground">可用工具（勾选 = 白名单；全部不勾选 = 纯分析智能体）</p>
            <CheckboxGroup
              className="grid max-h-52 grid-cols-1 gap-x-4 overflow-y-auto rounded-lg border border-separator p-3 sm:grid-cols-2 xl:grid-cols-3"
              value={formTools}
              onChange={setFormTools}
            >
              {AGENT_TOOLS.map((tool) => (
                <Checkbox key={tool} value={tool}>
                  <Checkbox.Content>
                    <Checkbox.Control>
                      <Checkbox.Indicator />
                    </Checkbox.Control>
                    <span className="mono-value text-sm">{tool}</span>
                  </Checkbox.Content>
                </Checkbox>
              ))}
            </CheckboxGroup>
          </div>
        </div>
      </ModalShell>

      {/* 运行单智能体 */}
      <ModalShell
        description={
          runAgent
            ? `${runAgent.name} · ${runAgent.role || "未设置职责"}${runAgent.tools?.length ? ` · 白名单 ${runAgent.tools.join("、")}` : " · 无工具（纯分析）"}`
            : undefined
        }
        footer={
          runPhase === "result" ? (
            <>
              <Button variant="tertiary" onPress={() => setRunAgent(null)}>
                关闭
              </Button>
              <Button
                variant="primary"
                onPress={() => {
                  setRunAgent(null);
                  setTab("runs");
                }}
              >
                查看执行记录
              </Button>
            </>
          ) : (
            <>
              <Button isDisabled={runPhase === "running"} variant="tertiary" onPress={() => setRunAgent(null)}>
                取消
              </Button>
              <Button isDisabled={runPhase === "running"} variant="primary" onPress={() => void submitRun()}>
                {runPhase === "running" ? "运行中…" : "运行"}
              </Button>
            </>
          )
        }
        isOpen={runAgent !== null}
        onOpenChange={(open) => {
          if (!open) setRunAgent(null);
        }}
        title={`运行智能体 ${runAgent?.name ?? ""}`}
      >
        <div className="flex flex-col gap-3">
          {runPhase === "form" ? (
            <>
              <TextField value={runGoal} onChange={setRunGoal}>
                <Label>目标 / 任务描述（该智能体按其职责与工具白名单自主执行）</Label>
                <TextArea
                  className="min-h-[88px] w-full"
                  placeholder="如：评估 192.168.10.0/24 的暴露面并给出风险结论（需包含 IP / CIDR / 域名 / URL）"
                />
              </TextField>
              <p className="text-xs text-muted">
                执行过程会调用真实扫描引擎工具，仅限已授权目标；白名单外工具不可用；结果自动写入执行记录。
              </p>
            </>
          ) : runPhase === "running" ? (
            <p className="text-sm text-muted">智能体执行中…（真实扫描可能需要数十秒，请勿关闭页面）</p>
          ) : runError ? (
            <div className="flex items-start gap-2 rounded-lg border border-danger/30 bg-danger/5 p-3 text-sm text-danger">
              <TriangleExclamation className="mt-0.5 size-4 shrink-0" />
              <span>{runError}</span>
            </div>
          ) : runResult ? (
            <div className="flex flex-col gap-3">
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
                <TagChip tone={runResult.success ? "success" : "danger"}>
                  {runResult.success ? "成功" : "失败"}
                </TagChip>
                <span>工具调用 {runResult.tool_calls?.length ?? 0} 次</span>
                <span>迭代 {runResult.iterations ?? "—"} 轮</span>
                {runResult.tools_whitelist?.length ? <span>白名单：{runResult.tools_whitelist.join("、")}</span> : null}
              </div>
              {runResult.tool_calls?.length ? (
                <div className="max-h-40 overflow-y-auto rounded-lg border border-separator bg-default/40 p-3 font-mono text-xs">
                  {runResult.tool_calls.map((call, index) => (
                    <div className="mb-1.5" key={`${call.tool ?? "tool"}-${index}`}>
                      <p className="text-accent">[{call.tool ?? "unknown"}]</p>
                      <p className="text-muted">{String(call.result ?? "").slice(0, 160)}</p>
                    </div>
                  ))}
                </div>
              ) : null}
              <div className="max-h-56 overflow-y-auto rounded-lg border border-separator bg-default/30 p-3 text-sm">
                <p className="whitespace-pre-wrap break-words text-foreground">
                  {runResult.analysis || runResult.error || "（无分析结论）"}
                </p>
              </div>
            </div>
          ) : null}
        </div>
      </ModalShell>

      {/* 删除确认 */}
      <ConfirmDialog
        confirmLabel="删除"
        description={deletingAgent ? `确认删除智能体 ${deletingAgent.id}？内置智能体不可删除，可改为停用。` : ""}
        isOpen={deletingAgent !== null}
        isPending={deleting}
        title="删除智能体"
        tone="danger"
        onOpenChange={(open) => {
          if (!open) setDeletingAgent(null);
        }}
        onConfirm={() => void submitDelete()}
      />
    </PageContainer>
  );
}
