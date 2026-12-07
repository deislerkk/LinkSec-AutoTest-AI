import { useMemo, useState } from "react";
import { Button, Tabs, toast } from "@heroui/react";
import { ScalesBalanced, ShieldCheck } from "@gravity-ui/icons";

import {
  ConfirmDialog,
  DataTable,
  DetailList,
  Mono,
  ModalShell,
  PageContainer,
  PageHeader,
  Panel,
  StatusChip,
  TagChip,
} from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { APPROVAL_STATUS_LABEL } from "@/lib/labels";
import { useAuth } from "@/lib/auth";
import { fmtDateTime } from "@/lib/format";
import { useAsyncData } from "@/lib/hooks";
import { useSettings } from "@/lib/settings";
import { useShellData } from "@/lib/shell-data";

interface Approval {
  id: string;
  display?: string;
  method?: string;
  path?: string;
  requester?: string;
  status?: string;
  json_body?: unknown;
  query_string?: string;
  created_at?: string;
  decided_by?: string | null;
  decided_at?: string | null;
  result?: unknown;
  http_status?: number | null;
  exec_key?: string | null;
}

const TABS = [
  { id: "pending", label: "待审批" },
  { id: "approved", label: "已批准" },
  { id: "executed", label: "已执行" },
  { id: "denied", label: "已拒绝" },
  { id: "failed", label: "执行失败" },
  { id: "all", label: "全部" },
];

function bodyText(value: unknown): string {
  if (value === null || value === undefined) return "—";
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

export function ApprovalsPage() {
  const { user } = useAuth();
  const { settings } = useSettings();
  const { refresh: refreshBadges } = useShellData();
  const isAdmin = user?.role === "admin";

  const { data, loading, error, reload } = useAsyncData<Approval[]>(async () => {
    return api<Approval[]>("/approvals");
  }, []);

  const [tab, setTab] = useState("pending");
  const [detailTarget, setDetailTarget] = useState<Approval | null>(null);
  const [approveTarget, setApproveTarget] = useState<Approval | null>(null);
  const [denyTarget, setDenyTarget] = useState<Approval | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const rows = useMemo(
    () => [...(data ?? [])].sort((a, b) => (b.created_at ?? "").localeCompare(a.created_at ?? "")),
    [data],
  );

  const counts = useMemo(() => {
    const result: Record<string, number> = {
      all: rows.length,
      pending: 0,
      approved: 0,
      executed: 0,
      denied: 0,
      failed: 0,
    };
    for (const row of rows) {
      const key = row.status ?? "";
      if (key in result) result[key] += 1;
    }
    return result;
  }, [rows]);

  const visibleRows = useMemo(
    () => (tab === "all" ? rows : rows.filter((row) => row.status === tab)),
    [rows, tab],
  );

  const decide = async (approval: Approval, decision: "approve" | "deny") => {
    setSubmitting(true);
    try {
      const result = await api<Approval>(
        `/approvals/${encodeURIComponent(approval.id)}/${decision}`,
        { method: "POST" },
      );
      if (decision === "deny") {
        toast.success("已拒绝该操作");
      } else if (result.status === "executed") {
        toast.success("已批准并执行完成", {
          description: result.http_status ? `回放 HTTP ${result.http_status}` : undefined,
        });
      } else if (result.status === "failed") {
        toast.danger("执行失败，请查看审批单结果", {
          description: result.http_status ? `回放 HTTP ${result.http_status}` : undefined,
        });
      } else {
        toast.info("审批已处理", { description: `当前状态：${result.status ?? "—"}` });
      }
      setApproveTarget(null);
      setDenyTarget(null);
      void reload(true);
      void refreshBadges();
    } catch (err) {
      toast.danger(decision === "deny" ? "拒绝失败" : "批准失败", {
        description: errorMessage(err),
      });
    } finally {
      setSubmitting(false);
    }
  };

  const columns = [
    {
      id: "id",
      header: "审批单",
      cell: (row: Approval) => <Mono>{row.id}</Mono>,
    },
    {
      id: "display",
      header: "操作",
      isRowHeader: true,
      cell: (row: Approval) => (
        <div className="min-w-0">
          <p className="text-sm font-medium text-foreground">{row.display || "—"}</p>
          <p className="mt-0.5 truncate text-[11px] text-muted">
            <Mono>{row.method || "—"}</Mono> <Mono>{row.path || "—"}</Mono>
          </p>
        </div>
      ),
    },
    {
      id: "requester",
      header: "请求人",
      cell: (row: Approval) => (
        <span className="text-sm text-muted">{row.requester || "—"}</span>
      ),
    },
    {
      id: "created_at",
      header: "创建时间",
      cell: (row: Approval) => (
        <span className="tabular text-xs text-muted">{fmtDateTime(row.created_at)}</span>
      ),
    },
    {
      id: "status",
      header: "状态",
      cell: (row: Approval) => (
        <StatusChip
          label={APPROVAL_STATUS_LABEL[row.status ?? ""] ?? row.status ?? "—"}
          status={row.status}
        />
      ),
    },
    {
      id: "decided_by",
      header: "决策人",
      cell: (row: Approval) => (
        <span className="text-sm text-muted">{row.decided_by || "—"}</span>
      ),
    },
    {
      id: "actions",
      header: "操作",
      cell: (row: Approval) => (
        <div className="flex flex-wrap items-center gap-1.5">
          <Button size="sm" variant="tertiary" onPress={() => setDetailTarget(row)}>
            详情
          </Button>
          {row.status === "pending" ? (
            isAdmin ? (
              <>
                <Button
                  isDisabled={row.requester === user?.username}
                  size="sm"
                  variant="primary"
                  onPress={() => setApproveTarget(row)}
                >
                  批准并执行
                </Button>
                <Button size="sm" variant="danger-soft" onPress={() => setDenyTarget(row)}>
                  拒绝
                </Button>
                {row.requester === user?.username ? (
                  <span className="text-xs text-muted">不能审批自己提交的申请</span>
                ) : null}
              </>
            ) : (
              <span className="text-xs text-muted">仅管理员可审批</span>
            )
          ) : null}
        </div>
      ),
    },
  ];

  return (
    <PageContainer>
      <PageHeader description="人机协同 — 高危操作审批与决策留痕" title="审批中心" />

      {!settings.approval_mode ? (
        <div className="flex items-start gap-2 rounded-xl border border-border bg-surface px-4 py-3 text-sm text-foreground shadow-surface">
          <ShieldCheck className="mt-0.5 size-4 shrink-0 text-muted" />
          <p>
            审批模式当前未开启：高危操作会直接执行，不会产生新的审批单；历史审批单与决策记录仍会保留。
          </p>
        </div>
      ) : null}

      <Panel
        description={
          loading ? "正在同步审批单…" : `共 ${counts.all} 张审批单 · 待审批 ${counts.pending} 张`
        }
        padded={false}
        title={
          <span className="flex items-center gap-2">
            <ScalesBalanced className="size-4 text-accent" />
            审批单列表
          </span>
        }
      >
        <div className="border-b border-separator px-4 pt-2">
          <Tabs
            className="w-full"
            selectedKey={tab}
            onSelectionChange={(key) => setTab(String(key))}
          >
            <Tabs.ListContainer>
              <Tabs.List aria-label="审批状态筛选">
                {TABS.map((item) => (
                  <Tabs.Tab id={item.id} key={item.id}>
                    {item.label}
                    <TagChip className="ml-1.5" tone="default">
                      {counts[item.id] ?? 0}
                    </TagChip>
                    <Tabs.Indicator />
                  </Tabs.Tab>
                ))}
              </Tabs.List>
            </Tabs.ListContainer>
          </Tabs>
        </div>
        <DataTable
          ariaLabel="审批单列表"
          columns={columns}
          empty={{
            icon: <ScalesBalanced className="size-5" />,
            title: "当前页签暂无审批单",
            hint: settings.approval_mode
              ? "高危操作提交后会自动进入待审批列表。"
              : "审批模式未开启，高危操作不会生成审批单。",
          }}
          error={error}
          getRowId={(row) => row.id}
          isLoading={loading}
          onRetry={() => void reload()}
          rows={visibleRows}
        />
      </Panel>

      {/* 详情 */}
      <ModalShell
        footer={
          <Button slot="close" variant="tertiary">
            关闭
          </Button>
        }
        isOpen={detailTarget !== null}
        onOpenChange={(open) => {
          if (!open) setDetailTarget(null);
        }}
        size="lg"
        title="审批单详情"
      >
        {detailTarget ? (
          <div className="flex flex-col gap-4">
            <DetailList
              columns={2}
              items={[
                { label: "审批单", value: <Mono>{detailTarget.id}</Mono> },
                {
                  label: "状态",
                  value: (
                    <StatusChip
                      label={
                        APPROVAL_STATUS_LABEL[detailTarget.status ?? ""] ??
                        detailTarget.status ??
                        "—"
                      }
                      status={detailTarget.status}
                    />
                  ),
                },
                { label: "操作", value: detailTarget.display || "—" },
                { label: "请求人", value: detailTarget.requester || "—" },
                { label: "请求方法", value: <Mono>{detailTarget.method || "—"}</Mono> },
                {
                  label: "请求路径",
                  span: 2,
                  value: <Mono className="break-all">{detailTarget.path || "—"}</Mono>,
                },
                { label: "创建时间", value: fmtDateTime(detailTarget.created_at) },
                {
                  label: "决策人",
                  value: detailTarget.decided_by || "—",
                },
                {
                  label: "决策时间",
                  value: detailTarget.decided_at ? fmtDateTime(detailTarget.decided_at) : "—",
                },
                {
                  label: "回放状态码",
                  value: detailTarget.http_status ? String(detailTarget.http_status) : "—",
                },
                {
                  label: "执行结果",
                  value:
                    detailTarget.result === null || detailTarget.result === undefined
                      ? "—"
                      : String(detailTarget.result),
                },
              ]}
            />
            <div>
              <p className="mb-1.5 text-xs font-medium text-muted">请求体</p>
              <pre className="max-h-56 overflow-auto rounded-lg border border-separator bg-default/50 px-3 py-2 font-mono text-xs whitespace-pre-wrap break-all text-foreground">
                {bodyText(detailTarget.json_body)}
              </pre>
            </div>
          </div>
        ) : null}
      </ModalShell>

      {/* 批准 */}
      <ConfirmDialog
        confirmLabel="批准并执行"
        description={
          approveTarget ? (
            <>
              操作：{approveTarget.display || "—"}
              <br />
              请求人：{approveTarget.requester || "—"}
              <br />
              路径：<Mono>{approveTarget.method || "—"}</Mono> <Mono>{approveTarget.path || "—"}</Mono>
              <br />
              批准后系统将以你的身份立即回放执行该请求，执行结果写入审批单与审计日志。
            </>
          ) : (
            "—"
          )
        }
        isOpen={approveTarget !== null}
        isPending={submitting}
        onConfirm={() => {
          if (approveTarget) void decide(approveTarget, "approve");
        }}
        onOpenChange={(open) => {
          if (!open) setApproveTarget(null);
        }}
        title="批准并立即执行该高危操作？"
        tone="danger"
      />

      {/* 拒绝 */}
      <ConfirmDialog
        confirmLabel="拒绝"
        description={
          denyTarget
            ? `拒绝后 ${denyTarget.requester || "请求人"} 需要重新发起申请，决策记录将留痕。`
            : "—"
        }
        isOpen={denyTarget !== null}
        isPending={submitting}
        onConfirm={() => {
          if (denyTarget) void decide(denyTarget, "deny");
        }}
        onOpenChange={(open) => {
          if (!open) setDenyTarget(null);
        }}
        title="拒绝该审批单？"
        tone="danger"
      />
    </PageContainer>
  );
}
