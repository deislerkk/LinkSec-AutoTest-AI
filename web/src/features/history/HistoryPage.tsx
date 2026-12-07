import { useMemo, useState } from "react";
import { Button, toast } from "@heroui/react";
import {
  ArrowRotateLeft,
  ClockArrowRotateLeft,
  FileText,
  Plus,
  Terminal,
} from "@gravity-ui/icons";
import { useNavigate } from "react-router-dom";

import {
  DataTable,
  DetailList,
  ErrorState,
  LoadingBlock,
  ModalShell,
  Mono,
  PageContainer,
  PageHeader,
  Panel,
  SearchInput,
  SectionLabel,
  StatusChip,
  TagChip,
  Toolbar,
} from "@/components/ui";
import { API_BASE, api, errorMessage, getToken } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import { useAsyncData } from "@/lib/hooks";
import { SCAN_PROFILE_LABEL, STAGE_LABEL } from "@/lib/labels";

interface ScanLog {
  ts?: string;
  level?: string;
  message?: string;
}

interface ScanHost {
  ip?: string;
}

export interface Scan {
  id: string;
  target: string;
  profile: string;
  profile_name?: string;
  status: string;
  progress?: number;
  logs?: ScanLog[];
  hosts?: ScanHost[];
  vuln_ids?: string[];
  risk_score?: number;
  tools_used?: string[];
  skipped_stages?: string[];
  warnings?: number;
  started_at?: string;
  finished_at?: string;
}

interface ReportResponse {
  success?: boolean;
  report?: string;
  model?: string;
  usage?: {
    total_tokens?: number;
    estimated?: boolean;
  };
}

type ReportFormat = "md" | "html" | "docx" | "pdf";

const REPORT_FORMATS: { format: ReportFormat; label: string }[] = [
  { format: "md", label: "Markdown" },
  { format: "html", label: "HTML" },
  { format: "docx", label: "Word" },
  { format: "pdf", label: "PDF" },
];

const LOG_LEVEL_META: Record<string, { label: string; className: string }> = {
  info: { label: "INFO", className: "text-accent" },
  ok: { label: "OK", className: "text-success" },
  run: { label: "RUN", className: "text-accent" },
  warn: { label: "WARN", className: "text-warning" },
  err: { label: "ERR", className: "text-danger" },
};

function timeValue(value?: string | null): number {
  if (!value) return 0;
  const normalized = value.includes("T") ? value : value.replace(" ", "T");
  const time = new Date(normalized).getTime();
  return Number.isNaN(time) ? 0 : time;
}

function profileLabel(scan: Scan): string {
  return scan.profile_name || SCAN_PROFILE_LABEL[scan.profile] || scan.profile || "—";
}

function riskClass(score?: number): string {
  const value = score ?? 0;
  if (value >= 7) return "text-danger";
  if (value >= 4) return "text-warning";
  return "text-success";
}

/** 后端日志可能带 emoji 标记（✅/❌/⚠️），按设计规范在展示层去除。 */
function cleanLogMessage(message?: string): string {
  return (message ?? "").replace(/^[✅❌⚠️\ufe0f]+\s*/u, "");
}

/** 报告正文可能包含后端生成的 emoji 标记，展示层按设计规范去除。 */
function sanitizeReport(text: string): string {
  return text.replace(/[🔴🟠🟡✅❌⚠️]/gu, "");
}

function logMeta(level?: string) {
  const key = (level || "info").toLowerCase();
  return LOG_LEVEL_META[key] ?? { label: key.toUpperCase(), className: "text-muted" };
}

function LogStream({
  logs,
  emptyLabel,
  maxHeightClassName = "max-h-[40vh]",
}: {
  logs: ScanLog[];
  emptyLabel: string;
  maxHeightClassName?: string;
}) {
  return (
    <div
      className={`overflow-y-auto rounded-lg border border-separator bg-default/40 p-3 font-mono text-xs leading-relaxed ${maxHeightClassName}`}
    >
      {logs.length === 0 ? (
        <p className="text-muted">{emptyLabel}</p>
      ) : (
        logs.map((log, index) => {
          const meta = logMeta(log.level);
          return (
            <div className="flex gap-2" key={`${log.ts ?? ""}-${index}`}>
              <span className="tabular shrink-0 text-muted">
                {(log.ts ?? "").slice(11, 19) || "--:--:--"}
              </span>
              <span className={`w-11 shrink-0 font-medium ${meta.className}`}>{meta.label}</span>
              <span className="min-w-0 break-words text-foreground">{cleanLogMessage(log.message)}</span>
            </div>
          );
        })
      )}
    </div>
  );
}

export function HistoryPage() {
  const navigate = useNavigate();

  const [query, setQuery] = useState("");
  const [reportScan, setReportScan] = useState<Scan | null>(null);
  const [reportOpen, setReportOpen] = useState(false);
  const [reportLoading, setReportLoading] = useState(false);
  const [reportError, setReportError] = useState<string | null>(null);
  const [reportText, setReportText] = useState("");
  const [reportModel, setReportModel] = useState("");
  const [evidenceScan, setEvidenceScan] = useState<Scan | null>(null);
  const [evidenceOpen, setEvidenceOpen] = useState(false);
  const [evidenceLoading, setEvidenceLoading] = useState(false);
  const [evidenceError, setEvidenceError] = useState<string | null>(null);

  const { data, loading, error, reload } = useAsyncData<Scan[]>(() => api<Scan[]>("/scans"), []);

  const history = useMemo(() => {
    const list = (data ?? []).filter((scan) => scan.status !== "running");
    return list.sort((a, b) => {
      const aTime = timeValue(a.finished_at) || timeValue(a.started_at);
      const bTime = timeValue(b.finished_at) || timeValue(b.started_at);
      return bTime - aTime;
    });
  }, [data]);

  const rows = useMemo(() => {
    const keyword = query.trim().toLowerCase();
    if (!keyword) return history;
    return history.filter((scan) => {
      const haystack = [scan.target, scan.id, profileLabel(scan), scan.status].join(" ").toLowerCase();
      return haystack.includes(keyword);
    });
  }, [history, query]);

  const openReport = async (scan: Scan) => {
    setReportScan(scan);
    setReportOpen(true);
    setReportLoading(true);
    setReportError(null);
    setReportText("");
    setReportModel("");
    try {
      const result = await api<ReportResponse>(`/ai/report/${scan.id}`, { method: "POST" });
      setReportText(result?.report ?? "");
      setReportModel(result?.model ?? "");
      if (!result?.report) setReportError("报告内容为空，请稍后重试");
    } catch (err) {
      setReportError(errorMessage(err));
    } finally {
      setReportLoading(false);
    }
  };

  const downloadReport = async (scan: Scan, format: ReportFormat) => {
    try {
      const token = getToken();
      const response = await fetch(
        `${API_BASE}/ai/report/${encodeURIComponent(scan.id)}/export?format=${format}`,
        { headers: token ? { Authorization: `Bearer ${token}` } : {} },
      );
      if (!response.ok) {
        let message = `请求失败（HTTP ${response.status}）`;
        try {
          const payload = (await response.json()) as { error?: string };
          if (payload?.error) message = payload.error;
        } catch {
          /* 非 JSON 错误体，保留 HTTP 状态提示 */
        }
        throw new Error(message);
      }
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `report-${scan.id}.${format}`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
      toast.success("已开始下载报告");
    } catch (err) {
      toast.danger("下载报告失败", { description: errorMessage(err) });
    }
  };

  const openEvidence = async (scan: Scan) => {
    setEvidenceScan(scan);
    setEvidenceOpen(true);
    setEvidenceLoading(true);
    setEvidenceError(null);
    try {
      const full = await api<Scan>(`/scans/${encodeURIComponent(scan.id)}`);
      setEvidenceScan(full);
    } catch (err) {
      setEvidenceError(errorMessage(err));
    } finally {
      setEvidenceLoading(false);
    }
  };

  const columns = [
    {
      id: "target",
      header: "目标",
      isRowHeader: true,
      cell: (row: Scan) => <span className="text-sm font-medium text-foreground">{row.target}</span>,
    },
    {
      id: "profile",
      header: "配置",
      className: "w-[1%] whitespace-nowrap",
      cell: (row: Scan) => <span className="text-sm text-muted">{profileLabel(row)}</span>,
    },
    {
      id: "hosts",
      header: "主机",
      className: "w-[1%] whitespace-nowrap",
      cell: (row: Scan) => <span className="tabular text-sm">{row.hosts?.length ?? 0}</span>,
    },
    {
      id: "vulns",
      header: "漏洞",
      className: "w-[1%] whitespace-nowrap",
      cell: (row: Scan) => (
        <span className="tabular text-sm font-medium text-danger">{row.vuln_ids?.length ?? 0}</span>
      ),
    },
    {
      id: "risk",
      header: "风险分",
      className: "w-[1%] whitespace-nowrap",
      cell: (row: Scan) => (
        <span className={`tabular text-sm font-semibold ${riskClass(row.risk_score)}`}>
          {row.risk_score ?? 0}
        </span>
      ),
    },
    {
      id: "status",
      header: "状态",
      className: "w-[1%] whitespace-nowrap",
      cell: (row: Scan) => (
        <span className="flex flex-wrap items-center gap-1.5">
          <StatusChip status={row.status} />
          {row.status === "completed_with_warnings" && row.warnings ? (
            <TagChip tone="warning">{`${row.warnings} 条警告`}</TagChip>
          ) : null}
        </span>
      ),
    },
    {
      id: "time",
      header: "时间",
      className: "w-[1%] whitespace-nowrap",
      cell: (row: Scan) => (
        <span className="whitespace-nowrap text-sm text-muted">
          {fmtDateTime(row.finished_at || row.started_at)}
        </span>
      ),
    },
    {
      id: "actions",
      header: "操作",
      className: "w-[1%]",
      cell: (row: Scan) => (
        <div className="flex items-center gap-1">
          <Button size="sm" variant="tertiary" onPress={() => void openReport(row)}>
            <FileText className="size-4" />
            生成报告
          </Button>
          <Button size="sm" variant="tertiary" onPress={() => void openEvidence(row)}>
            <Terminal className="size-4" />
            日志与证据
            {(row.skipped_stages ?? []).length > 0
              ? `（${row.skipped_stages?.length ?? 0} 跳过）`
              : ""}
          </Button>
        </div>
      ),
    },
  ];

  return (
    <PageContainer>
      <PageHeader
        actions={
          <>
            <Button variant="secondary" onPress={() => void reload()}>
              <ArrowRotateLeft className="size-4" />
              刷新
            </Button>
            <Button variant="primary" onPress={() => navigate("/scans")}>
              <Plus className="size-4" />
              新建扫描
            </Button>
          </>
        }
        description={`共 ${history.length} 次历史扫描记录；可生成报告并追溯工具执行证据`}
        title="扫描历史"
      />

      <Panel padded={false} title="历史记录" description="已结束的扫描任务（完成 / 完成有警告 / 失败 / 已停止 / 已中断）">
        <div className="border-b border-separator px-4 py-3">
          <Toolbar>
            <SearchInput
              ariaLabel="搜索扫描历史"
              onChange={setQuery}
              placeholder="搜索目标、任务 ID 或扫描配置…"
              value={query}
            />
            <span className="text-xs text-muted">列表按结束时间倒序，失败与跳过阶段会保留证据</span>
          </Toolbar>
        </div>
        <DataTable
          ariaLabel="扫描历史记录"
          columns={columns}
          empty={{
            icon: <ClockArrowRotateLeft className="size-5" />,
            title: "暂无历史记录",
            hint: "扫描完成、停止或被中断后，记录会出现在这里。",
            action: (
              <Button size="sm" variant="secondary" onPress={() => navigate("/scans")}>
                新建扫描
              </Button>
            ),
          }}
          error={error}
          getRowId={(row) => row.id}
          isLoading={loading}
          onRetry={() => void reload()}
          rows={rows}
        />
      </Panel>

      <ModalShell
        description={
          reportScan
            ? `扫描 ${reportScan.target} · ${profileLabel(reportScan)} · ${fmtDateTime(
                reportScan.finished_at || reportScan.started_at,
              )}`
            : undefined
        }
        isOpen={reportOpen}
        onOpenChange={(open) => {
          if (!open) setReportOpen(false);
        }}
        size="lg"
        title="渗透测试报告"
        footer={
          <div className="flex w-full items-center justify-between gap-2">
            <span className="text-xs text-muted">
              {reportModel === "mock"
                ? "当前为内置演示报告（mock），仅用于流程演示"
                : "报告由 AI 生成，关键结论需人工复核"}
            </span>
            <Button variant="secondary" onPress={() => setReportOpen(false)}>
              关闭
            </Button>
          </div>
        }
      >
        {reportScan ? (
          <div className="flex flex-col gap-3">
            <Toolbar>
              <span className="self-center text-xs text-muted">下载：</span>
              {REPORT_FORMATS.map((item) => (
                <Button
                  key={item.format}
                  size="sm"
                  variant="tertiary"
                  onPress={() => void downloadReport(reportScan, item.format)}
                >
                  {item.label}
                </Button>
              ))}
              {reportModel === "mock" ? <TagChip tone="default">演示报告（mock）</TagChip> : null}
            </Toolbar>
            {reportLoading ? (
              <LoadingBlock label="正在生成报告…" />
            ) : reportError ? (
              <ErrorState message={reportError} onRetry={() => void openReport(reportScan)} />
            ) : (
              <div className="max-h-[52vh] overflow-y-auto whitespace-pre-wrap rounded-lg border border-separator bg-default/40 p-4 font-mono text-xs leading-relaxed text-foreground">
                {sanitizeReport(reportText)}
              </div>
            )}
          </div>
        ) : null}
      </ModalShell>

      <ModalShell
        description={
          evidenceScan
            ? `${profileLabel(evidenceScan)} · 结束于 ${fmtDateTime(
                evidenceScan.finished_at || evidenceScan.started_at,
              )}`
            : undefined
        }
        isOpen={evidenceOpen}
        onOpenChange={(open) => {
          if (!open) setEvidenceOpen(false);
        }}
        size="lg"
        title={evidenceScan ? `扫描日志与证据 — ${evidenceScan.target}` : "扫描日志与证据"}
        footer={
          <Button variant="secondary" onPress={() => setEvidenceOpen(false)}>
            关闭
          </Button>
        }
      >
        {evidenceLoading ? (
          <LoadingBlock label="正在加载扫描证据…" />
        ) : evidenceError ? (
          <ErrorState
            message={evidenceError}
            onRetry={() => (evidenceScan ? void openEvidence(evidenceScan) : undefined)}
          />
        ) : evidenceScan ? (
          <div className="flex flex-col gap-4">
            <DetailList
              columns={2}
              items={[
                { label: "状态", value: <StatusChip status={evidenceScan.status} /> },
                {
                  label: "风险评分",
                  value: (
                    <span className={`tabular text-sm font-semibold ${riskClass(evidenceScan.risk_score)}`}>
                      {evidenceScan.risk_score ?? 0}
                    </span>
                  ),
                },
                {
                  label: "实际执行工具",
                  value:
                    (evidenceScan.tools_used ?? []).length > 0 ? (
                      <span className="mono-value">{(evidenceScan.tools_used ?? []).join("、")}</span>
                    ) : (
                      <span className="text-danger">无</span>
                    ),
                },
                {
                  label: "跳过阶段",
                  value:
                    (evidenceScan.skipped_stages ?? []).length > 0 ? (
                      <span>{(evidenceScan.skipped_stages ?? []).map((stage) => STAGE_LABEL[stage] ?? stage).join("、")}</span>
                    ) : (
                      "无"
                    ),
                },
                {
                  label: "警告",
                  value: `${evidenceScan.warnings ?? 0} 条`,
                },
                {
                  label: "任务 ID",
                  value: <Mono>{evidenceScan.id}</Mono>,
                },
              ]}
            />
            <div>
              <SectionLabel>执行日志</SectionLabel>
              <div className="mt-2">
                <LogStream
                  emptyLabel="该扫描没有留下日志记录。"
                  logs={evidenceScan.logs ?? []}
                />
              </div>
            </div>
          </div>
        ) : null}
      </ModalShell>
    </PageContainer>
  );
}
