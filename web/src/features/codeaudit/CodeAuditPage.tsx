import { useMemo, useRef, useState } from "react";
import { Button, Input, Label, TextField, TextArea, toast } from "@heroui/react";
import {
  ArrowRotateLeft,
  FileMagnifier,
  MagicWand,
  Play,
  TriangleExclamation,
} from "@gravity-ui/icons";

import {
  DataTable,
  EmptyState,
  Mono,
  PageContainer,
  PageHeader,
  Panel,
  SeverityChip,
  StatCard,
  TagChip,
} from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { fmtDateTime, fmtNumber } from "@/lib/format";
import { useAsyncData, usePolling } from "@/lib/hooks";

interface AuditTask {
  name?: string;
  path?: string;
  background?: string;
}

interface AuditPlan {
  rationale?: string;
  exclude?: string;
  tasks?: AuditTask[];
}

interface AuditComment {
  path?: string;
  startLine?: number;
  endLine?: number;
  severity?: string;
  category?: string;
  content?: string;
  existingCode?: string;
  suggestionCode?: string;
  task?: string;
}

interface AuditTaskResult {
  task?: AuditTask;
  comments?: number;
  error?: string | null;
}

interface AuditResult {
  repo_path?: string;
  tasks?: AuditTaskResult[];
  comments?: AuditComment[];
  severity_count?: Record<string, number>;
  engine?: string;
}

interface AuditJob {
  id: string;
  status?: string;
  logs?: string[];
  repo_path?: string;
  requirement?: string;
  plan?: AuditPlan;
  result?: AuditResult | null;
  error?: string | null;
  created_at?: string;
  updated_at?: string;
}

interface PlanResponse {
  plan?: AuditPlan;
  tree?: string;
}

const JOB_STATUS_LABEL: Record<string, string> = {
  pending: "排队中",
  planning: "解析计划",
  running: "审计中",
  done: "完成",
  failed: "失败",
  interrupted: "已中断",
};

const JOB_STATUS_TONE: Record<string, "accent" | "success" | "danger" | "warning" | "default"> = {
  pending: "warning",
  planning: "warning",
  running: "accent",
  done: "success",
  failed: "danger",
  interrupted: "warning",
};

const RUNNING_STATUS = new Set(["running", "pending", "planning"]);
const SEVERITY_ORDER = ["critical", "high", "medium", "low"];

const DEMO_NOTE =
  "演示引擎：内置演示发现（安装 OpenCodeReview CLI 后为真实审计结果）；后端异步作业状态可能未持久化，作业可能停留在「审计中」。";

function engineLabel(engine?: string): string {
  if (!engine) return "—";
  return engine === "ocr" ? "OpenCodeReview" : "演示引擎";
}

function sortJobs(jobs: AuditJob[]): AuditJob[] {
  return [...jobs].sort((a, b) => (b.created_at ?? "").localeCompare(a.created_at ?? ""));
}

export function CodeAuditPage() {
  const { user } = useAuth();
  const canWrite = user?.role === "admin";

  const history = useAsyncData<AuditJob[]>(async () => sortJobs(await api<AuditJob[]>("/code-audit/jobs")), []);

  const [requirement, setRequirement] = useState("");
  const [repoPath, setRepoPath] = useState("");
  const [planData, setPlanData] = useState<PlanResponse | null>(null);
  const [planLoading, setPlanLoading] = useState(false);
  const [planError, setPlanError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [currentJob, setCurrentJob] = useState<AuditJob | null>(null);
  const [jobError, setJobError] = useState<string | null>(null);
  const [pollTimedOut, setPollTimedOut] = useState(false);
  const pollCountRef = useRef(0);

  const loadJob = async (jobId: string, resetPoll = false) => {
    if (resetPoll) {
      pollCountRef.current = 0;
      setPollTimedOut(false);
    }
    try {
      const job = await api<AuditJob>(`/code-audit/jobs/${encodeURIComponent(jobId)}`);
      setCurrentJob(job);
      setJobError(null);
      if (RUNNING_STATUS.has(job.status ?? "")) {
        pollCountRef.current += 1;
        // 后端异步状态未持久化时作业可能永远 running：轮询 30 次（约 45s）后停止并提示。
        if (pollCountRef.current > 30) setPollTimedOut(true);
      } else {
        void history.reload(true);
      }
    } catch (err) {
      setJobError(errorMessage(err));
    }
  };

  const pollingEnabled = Boolean(
    currentJob && !pollTimedOut && RUNNING_STATUS.has(currentJob.status ?? ""),
  );
  usePolling(() => {
    if (currentJob?.id) void loadJob(currentJob.id);
  }, 1500, pollingEnabled);

  const generatePlan = async () => {
    if (!requirement.trim()) {
      toast.warning("请输入审计需求");
      return;
    }
    setPlanLoading(true);
    setPlanError(null);
    setPlanData(null);
    try {
      const result = await api<PlanResponse>("/code-audit/plan", {
        method: "POST",
        body: { repo_path: repoPath.trim(), requirement: requirement.trim() },
      });
      setPlanData(result);
      toast.success(`计划已生成：${result.plan?.tasks?.length ?? 0} 个任务`, {
        description: "确认计划后即可启动异步审计作业。",
      });
    } catch (err) {
      setPlanError(errorMessage(err));
    } finally {
      setPlanLoading(false);
    }
  };

  const startJob = async () => {
    if (!planData?.plan) return;
    setStarting(true);
    try {
      const result = await api<{ job_id?: string; status?: string }>("/code-audit/jobs", {
        method: "POST",
        body: {
          repo_path: repoPath.trim(),
          requirement: requirement.trim(),
          plan: planData.plan,
        },
      });
      if (!result.job_id) {
        toast.danger("启动失败", { description: "后端未返回作业 ID" });
        return;
      }
      toast.success("审计作业已启动", { description: "作业状态会自动轮询更新。" });
      pollCountRef.current = 0;
      setPollTimedOut(false);
      await loadJob(result.job_id, true);
      void history.reload(true);
    } catch (err) {
      toast.danger("启动审计作业失败", { description: errorMessage(err) });
    } finally {
      setStarting(false);
    }
  };

  const refreshCurrentJob = () => {
    if (!currentJob) return;
    void loadJob(currentJob.id, true);
  };

  const result = currentJob?.result;
  const commentCount = result?.comments?.length ?? 0;
  const severityCount = result?.severity_count ?? {};
  const findings = useMemo(() => {
    const list = [...(result?.comments ?? [])];
    return list.sort((a, b) => {
      const ai = SEVERITY_ORDER.indexOf(a.severity ?? "");
      const bi = SEVERITY_ORDER.indexOf(b.severity ?? "");
      if (ai !== bi) return (ai === -1 ? 99 : ai) - (bi === -1 ? 99 : bi);
      return `${a.path ?? ""}:${a.startLine ?? 0}`.localeCompare(`${b.path ?? ""}:${b.startLine ?? 0}`);
    });
  }, [result]);

  const plan = planData?.plan;

  const historyColumns = [
    {
      id: "id",
      header: "作业",
      cell: (job: AuditJob) => <Mono className="text-xs">{job.id}</Mono>,
    },
    {
      id: "requirement",
      header: "需求",
      isRowHeader: true,
      cell: (job: AuditJob) => (
        <span className="block max-w-[300px] truncate text-sm text-foreground" title={job.requirement ?? ""}>
          {job.requirement || "—"}
        </span>
      ),
    },
    {
      id: "status",
      header: "状态",
      cell: (job: AuditJob) => (
        <TagChip tone={JOB_STATUS_TONE[job.status ?? ""] ?? "default"}>
          {JOB_STATUS_LABEL[job.status ?? ""] ?? job.status ?? "—"}
        </TagChip>
      ),
    },
    {
      id: "findings",
      header: "发现",
      cell: (job: AuditJob) => (
        <span className="tabular text-sm">{job.result?.comments?.length ?? "—"}</span>
      ),
    },
    {
      id: "engine",
      header: "引擎",
      cell: (job: AuditJob) => <span className="text-xs text-muted">{engineLabel(job.result?.engine)}</span>,
    },
    {
      id: "created",
      header: "时间",
      cell: (job: AuditJob) => (
        <span className="tabular whitespace-nowrap text-xs text-muted">{fmtDateTime(job.created_at)}</span>
      ),
    },
    {
      id: "actions",
      header: "操作",
      cell: (job: AuditJob) => (
        <Button size="sm" variant="tertiary" onPress={() => void loadJob(job.id, true)}>
          查看
        </Button>
      ),
    },
  ];

  const findingColumns = [
    {
      id: "severity",
      header: "严重度",
      cell: (comment: AuditComment) => <SeverityChip severity={comment.severity} />,
    },
    {
      id: "category",
      header: "类别",
      isRowHeader: true,
      cell: (comment: AuditComment) => <span className="text-sm font-medium text-foreground">{comment.category || "—"}</span>,
    },
    {
      id: "location",
      header: "文件:行",
      cell: (comment: AuditComment) => (
        <Mono className="text-xs text-accent">
          {comment.path || "—"}:{comment.startLine ?? "-"}
        </Mono>
      ),
    },
    {
      id: "task",
      header: "任务",
      cell: (comment: AuditComment) => <span className="text-xs text-muted">{comment.task || "—"}</span>,
    },
    {
      id: "content",
      header: "发现",
      cell: (comment: AuditComment) => (
        <span className="block max-w-[320px] text-sm text-foreground" title={comment.content ?? ""}>
          {comment.content || "—"}
        </span>
      ),
    },
    {
      id: "suggestion",
      header: "修复建议",
      cell: (comment: AuditComment) => (
        <span className="mono-value block max-w-[200px] text-xs text-muted" title={comment.suggestionCode ?? ""}>
          {comment.suggestionCode || "—"}
        </span>
      ),
    },
  ];

  return (
    <PageContainer>
      <PageHeader
        actions={
          <TagChip tone="default">
            引擎：演示引擎（OpenCodeReview CLI 未安装时回退）
          </TagChip>
        }
        description="自然语言描述审计需求 → AI 生成扫描计划 → 异步审计 → 可视化发现（引擎：OpenCodeReview CLI，未安装时内置演示引擎）"
        title="源码审计"
      />

      {!canWrite ? (
        <div className="rounded-lg border border-warning/30 bg-warning/5 px-3 py-2 text-sm text-warning">
          当前角色（{user?.role ?? "未知"}）没有发起源码审计的权限（仅管理员），可查看历史作业与已有发现。
        </div>
      ) : null}

      <div className="grid gap-4 xl:grid-cols-2">
        <Panel
          description="用自然语言描述审计关注点；仓库路径留空时使用演示目标。"
          title={
            <span className="flex items-center gap-2">
              <MagicWand className="size-4 text-muted" />
              审计需求
            </span>
          }
        >
          <div className="flex flex-col gap-4">
            <TextField isDisabled={!canWrite} isRequired value={requirement} onChange={setRequirement}>
              <Label>自然语言需求</Label>
              <TextArea
                className="min-h-[76px] w-full"
                placeholder="如：重点审计用户模块的越权与 SQL 注入，以及硬编码密钥"
              />
            </TextField>
            <TextField isDisabled={!canWrite} value={repoPath} onChange={setRepoPath}>
              <Label>仓库路径（留空 = 演示目标仓库）</Label>
              <Input placeholder="/opt/repo 或 C:\path\repo" />
            </TextField>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                isDisabled={!canWrite || planLoading || !requirement.trim()}
                variant="primary"
                onPress={() => void generatePlan()}
              >
                <MagicWand className="size-4" />
                {planLoading ? "生成中…" : "生成扫描计划"}
              </Button>
              <span className="text-xs text-muted">计划由后端按目录结构与需求关键词生成（无 LLM Key 时为演示计划）。</span>
            </div>

            {planError ? (
              <div className="flex items-start gap-2 rounded-lg border border-danger/30 bg-danger/5 p-3 text-sm text-danger">
                <TriangleExclamation className="mt-0.5 size-4 shrink-0" />
                <span>{planError}</span>
              </div>
            ) : null}

            {plan ? (
              <div className="rounded-lg border border-separator bg-default/30 p-3">
                <p className="text-xs font-medium text-muted">AI 计划解读</p>
                <p className="mt-1 whitespace-pre-wrap break-words text-sm text-foreground">{plan.rationale || "—"}</p>
                <div className="mt-3 flex flex-col gap-1.5">
                  {(plan.tasks ?? []).map((task, index) => (
                    <div className="flex flex-wrap items-center gap-2 text-sm" key={`${task.name ?? "task"}-${index}`}>
                      <span className="text-foreground">
                        {index + 1}. {task.name || "未命名任务"}
                      </span>
                      <TagChip tone="default">{task.path || "整仓"}</TagChip>
                    </div>
                  ))}
                </div>
                <p className="mt-2 text-xs text-muted">排除：{plan.exclude || "—"}</p>
                <Button
                  className="mt-3"
                  isDisabled={!canWrite || starting}
                  variant="primary"
                  onPress={() => void startJob()}
                >
                  <Play className="size-4" />
                  {starting ? "启动中…" : "确认并启动审计"}
                </Button>
              </div>
            ) : null}
          </div>
        </Panel>

        <Panel
          actions={
            currentJob ? (
              <Button size="sm" variant="secondary" onPress={refreshCurrentJob}>
                <ArrowRotateLeft className="size-4" />
                刷新作业
              </Button>
            ) : null
          }
          description={
            currentJob
              ? `作业 ${currentJob.id} · 需求：${currentJob.requirement || "—"}`
              : "发起审计后在此展示状态、统计、发现与执行日志。"
          }
          title="审计作业"
        >
          {jobError ? (
            <div className="flex items-start gap-2 rounded-lg border border-danger/30 bg-danger/5 p-3 text-sm text-danger">
              <TriangleExclamation className="mt-0.5 size-4 shrink-0" />
              <span>{jobError}</span>
            </div>
          ) : !currentJob ? (
            <EmptyState
              hint="在左侧输入需求生成计划，确认后即可启动异步审计作业。"
              title="尚未发起审计作业"
            />
          ) : (
            <div className="flex flex-col gap-3">
              <div className="flex flex-wrap items-center gap-2">
                <TagChip tone={JOB_STATUS_TONE[currentJob.status ?? ""] ?? "default"}>
                  {JOB_STATUS_LABEL[currentJob.status ?? ""] ?? currentJob.status ?? "—"}
                </TagChip>
                <Mono className="text-xs">{currentJob.id}</Mono>
                {currentJob.updated_at ? (
                  <span className="text-xs text-muted">更新于 {fmtDateTime(currentJob.updated_at)}</span>
                ) : null}
              </div>

              {currentJob.error ? (
                <div className="rounded-lg border border-danger/30 bg-danger/5 p-3 text-sm text-danger">{currentJob.error}</div>
              ) : null}

              {pollTimedOut && RUNNING_STATUS.has(currentJob.status ?? "") ? (
                <div className="rounded-lg border border-warning/30 bg-warning/5 p-3 text-sm text-warning">
                  作业状态未更新（后端异步作业状态可能未落库），请稍后点击「刷新作业」重试；{DEMO_NOTE}
                </div>
              ) : null}

              {result ? (
                <>
                  <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-5">
                    <StatCard
                      hint={engineLabel(result.engine)}
                      label="发现总数"
                      tone="accent"
                      value={fmtNumber(commentCount)}
                    />
                    <StatCard hint="critical" label="严重" tone="danger" value={fmtNumber(severityCount.critical ?? 0)} />
                    <StatCard hint="high" label="高危" tone="warning" value={fmtNumber(severityCount.high ?? 0)} />
                    <StatCard hint="medium" label="中危" tone="accent" value={fmtNumber(severityCount.medium ?? 0)} />
                    <StatCard hint="low" label="低危" tone="default" value={fmtNumber(severityCount.low ?? 0)} />
                  </div>
                  <DataTable
                    ariaLabel="源码审计发现"
                    columns={findingColumns}
                    empty={{
                      title: "本次审计未发现匹配项",
                      hint: "可调整需求关键词后重新生成计划；演示引擎仅按关键词匹配展示示例发现。",
                    }}
                    getRowId={(comment) => `${comment.path ?? "p"}:${comment.startLine ?? 0}:${comment.category ?? ""}`}
                    rows={findings.slice(0, 50)}
                  />
                </>
              ) : RUNNING_STATUS.has(currentJob.status ?? "") ? (
                <div className="flex items-center gap-2 rounded-lg border border-separator bg-default/30 p-3 text-sm text-muted">
                  <ArrowRotateLeft className="size-4 animate-spin" />
                  审计执行中…（每 1.5 秒轮询作业状态，最长约 45 秒后停止自动轮询）
                </div>
              ) : null}

              <div>
                <p className="mb-1.5 text-xs font-medium text-muted">执行日志</p>
                <div className="max-h-48 overflow-y-auto rounded-lg border border-separator bg-default/40 p-3 font-mono text-xs">
                  {currentJob.logs?.length ? (
                    (currentJob.logs.slice(-12) ?? []).map((line, index) => (
                      <p className="text-muted" key={`${index}-${line.slice(0, 24)}`}>
                        {line}
                      </p>
                    ))
                  ) : (
                    <p className="text-muted">暂无日志</p>
                  )}
                </div>
              </div>

              <p className="text-xs text-muted">{DEMO_NOTE}</p>
            </div>
          )}
        </Panel>
      </div>

      <Panel
        actions={
          <Button size="sm" variant="secondary" onPress={() => void history.reload()}>
            <ArrowRotateLeft className="size-4" />
            刷新
          </Button>
        }
        description={`共 ${history.data?.length ?? 0} 个作业；点击「查看」可回看作业状态与发现。`}
        padded={false}
        title={
          <span className="flex items-center gap-2">
            <FileMagnifier className="size-4 text-muted" />
            历史作业
          </span>
        }
      >
        <DataTable
          ariaLabel="源码审计历史作业"
          columns={historyColumns}
          empty={{
            icon: <FileMagnifier className="size-5" />,
            title: "暂无审计作业",
            hint: "在左侧输入审计需求并启动第一个作业。",
          }}
          error={history.error}
          getRowId={(job) => job.id}
          isLoading={history.loading}
          onRetry={() => void history.reload()}
          rows={sortJobs(history.data ?? [])}
        />
      </Panel>

      <p className="text-center text-xs text-muted">
        已知后端限制：Go 版异步作业结果未写回状态存储，作业可能停留在「审计中」，此时可点击「刷新作业」查看，或在最终报告中将该能力标注为演示。
      </p>
    </PageContainer>
  );
}
