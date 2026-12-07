import { useCallback, useMemo, useState } from "react";
import { Button, Tabs } from "@heroui/react";
import { ArrowRotateLeft, Wallet } from "@gravity-ui/icons";

import {
  DataTable,
  EmptyState,
  LoadingBlock,
  Mono,
  PageContainer,
  PageHeader,
  Panel,
  StatCard,
  TagChip,
  Toolbar,
} from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { fmtDateTime, fmtNumber } from "@/lib/format";
import { useAsyncData } from "@/lib/hooks";

interface TokenStats {
  conversations?: number;
  tasks?: number;
  records?: number;
}

interface TokenSummary {
  scope_id: string;
  title?: string;
  messages?: number;
  prompt_tokens?: number;
  completion_tokens?: number;
  total_tokens?: number;
  model?: string;
  /** Go 后端字段 */
  last_activity?: string;
  /** Python 旧后端字段（兼容） */
  last_at?: string;
}

interface TokenRecord {
  id?: string;
  scope?: string;
  scope_id?: string;
  title?: string;
  model?: string;
  prompt_tokens?: number;
  completion_tokens?: number;
  total_tokens?: number;
  note?: string;
  /** Go 后端字段 */
  created_at?: string;
  /** Python 旧后端字段（兼容） */
  timestamp?: string;
}

interface TokenDetail {
  scope_id: string;
  records: TokenRecord[];
  total_tokens: number;
  prompt_tokens: number;
  completion_tokens: number;
}

type TokenScope = "task" | "conversation";

const SCOPE_LABEL: Record<TokenScope, string> = {
  task: "任务维度",
  conversation: "对话维度",
};

function summaryTime(row: TokenSummary): string {
  return row.last_activity ?? row.last_at ?? "";
}

function recordTime(row: TokenRecord): string {
  return row.created_at ?? row.timestamp ?? "";
}

/** 兼容 Go（数组）与 Python（对象）两种明细返回形状。 */
function normalizeDetail(scopeId: string, payload: unknown): TokenDetail {
  const list: TokenRecord[] = Array.isArray(payload)
    ? (payload as TokenRecord[])
    : ((payload as { records?: TokenRecord[] } | null)?.records ?? []);
  const sum = (field: "prompt_tokens" | "completion_tokens" | "total_tokens") =>
    list.reduce((acc, item) => acc + (item[field] ?? 0), 0);
  return {
    scope_id: Array.isArray(payload)
      ? scopeId
      : ((payload as { scope_id?: string } | null)?.scope_id ?? scopeId),
    records: list,
    prompt_tokens: sum("prompt_tokens"),
    completion_tokens: sum("completion_tokens"),
    total_tokens: sum("total_tokens"),
  };
}

export function TokensPage() {
  // Go 后端只写入 task 维度记录，默认展示任务维度（规格 §2.5）。
  const [scope, setScope] = useState<TokenScope>("task");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<TokenDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const stats = useAsyncData<TokenStats>(() => api<TokenStats>("/ai/tokens/stats"), []);
  const list = useAsyncData<TokenSummary[]>(
    () => api<TokenSummary[]>("/ai/tokens", { query: { scope } }),
    [scope],
  );

  const rows = useMemo(() => {
    const result = [...(list.data ?? [])];
    return result.sort((a, b) => summaryTime(b).localeCompare(summaryTime(a)));
  }, [list.data]);

  const scopeTotal = useMemo(
    () => rows.reduce((acc, row) => acc + (row.total_tokens ?? 0), 0),
    [rows],
  );

  const openDetail = useCallback(
    async (row: TokenSummary) => {
      setSelectedId(row.scope_id);
      setDetail(null);
      setDetailError(null);
      setDetailLoading(true);
      try {
        const payload = await api<unknown>(`/ai/tokens/${encodeURIComponent(row.scope_id)}`);
        setDetail(normalizeDetail(row.scope_id, payload));
      } catch (err) {
        setDetailError(errorMessage(err));
      } finally {
        setDetailLoading(false);
      }
    },
    [],
  );

  const refresh = useCallback(() => {
    void stats.reload(true);
    void list.reload();
  }, [stats, list]);

  const summaryColumns = [
    {
      id: "title",
      header: scope === "task" ? "任务名称" : "对话主题",
      isRowHeader: true,
      cell: (row: TokenSummary) => (
        <span className="block max-w-[280px] truncate text-sm font-medium text-foreground">
          {row.title || "—"}
        </span>
      ),
    },
    {
      id: "id",
      header: "ID",
      cell: (row: TokenSummary) => <Mono className="text-xs">{row.scope_id.slice(0, 16)}</Mono>,
    },
    {
      id: "messages",
      header: "调用次数",
      cell: (row: TokenSummary) => <span className="tabular text-sm">{fmtNumber(row.messages ?? 0)}</span>,
    },
    {
      id: "prompt",
      header: "输入 Tokens",
      cell: (row: TokenSummary) => (
        <span className="tabular text-sm text-accent">{fmtNumber(row.prompt_tokens ?? 0)}</span>
      ),
    },
    {
      id: "completion",
      header: "输出 Tokens",
      cell: (row: TokenSummary) => (
        <span className="tabular text-sm text-foreground">{fmtNumber(row.completion_tokens ?? 0)}</span>
      ),
    },
    {
      id: "total",
      header: "合计 Tokens",
      cell: (row: TokenSummary) => (
        <span className="tabular text-sm font-semibold text-foreground">{fmtNumber(row.total_tokens ?? 0)}</span>
      ),
    },
    {
      id: "last",
      header: "最近活动",
      cell: (row: TokenSummary) => (
        <span className="tabular whitespace-nowrap text-xs text-muted">{fmtDateTime(summaryTime(row))}</span>
      ),
    },
    {
      id: "actions",
      header: "操作",
      cell: (row: TokenSummary) => (
        <Button size="sm" variant="tertiary" onPress={() => void openDetail(row)}>
          明细
        </Button>
      ),
    },
  ];

  const detailColumns = [
    {
      id: "time",
      header: "时间",
      cell: (record: TokenRecord) => (
        <span className="tabular whitespace-nowrap text-xs text-muted">{fmtDateTime(recordTime(record))}</span>
      ),
    },
    {
      id: "note",
      header: "说明",
      isRowHeader: true,
      cell: (record: TokenRecord) => (
        <span className="text-sm text-foreground">{record.note || record.title || "—"}</span>
      ),
    },
    {
      id: "model",
      header: "模型",
      cell: (record: TokenRecord) => <Mono className="text-xs text-muted">{record.model || "—"}</Mono>,
    },
    {
      id: "prompt",
      header: "输入",
      cell: (record: TokenRecord) => <span className="tabular text-sm">{fmtNumber(record.prompt_tokens ?? 0)}</span>,
    },
    {
      id: "completion",
      header: "输出",
      cell: (record: TokenRecord) => (
        <span className="tabular text-sm">{fmtNumber(record.completion_tokens ?? 0)}</span>
      ),
    },
    {
      id: "total",
      header: "合计",
      cell: (record: TokenRecord) => (
        <span className="tabular text-sm font-semibold">{fmtNumber(record.total_tokens ?? 0)}</span>
      ),
    },
  ];

  return (
    <PageContainer>
      <PageHeader
        actions={
          <Button size="sm" variant="secondary" onPress={refresh}>
            <ArrowRotateLeft className="size-4" />
            刷新
          </Button>
        }
        description="按单个任务 / 单次对话统计输入、输出 Token（非全局汇总）"
        title="Token 用量"
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard hint="按对话聚合" label="对话" value={fmtNumber(stats.data?.conversations ?? 0)} icon={<Wallet />} />
        <StatCard hint="按任务聚合" label="任务" tone="accent" value={fmtNumber(stats.data?.tasks ?? 0)} icon={<Wallet />} />
        <StatCard hint="台账记录条数" label="记录" value={fmtNumber(stats.data?.records ?? 0)} icon={<Wallet />} />
        <StatCard
          hint={scope === "task" ? "当前「任务」维度累计" : "当前「对话」维度累计"}
          label="合计 Tokens"
          tone="success"
          value={fmtNumber(scopeTotal)}
          icon={<Wallet />}
        />
      </div>

      <Panel
        padded={false}
        title="用量汇总"
        description="每行代表单个任务 / 单次对话的累计用量；点击「明细」查看逐条记录。"
      >
        <div className="border-b border-separator px-4 py-3">
          <Toolbar>
            <Tabs
              aria-label="Token 维度"
              selectedKey={scope}
              onSelectionChange={(key) => {
                setScope(String(key) as TokenScope);
                setSelectedId(null);
                setDetail(null);
                setDetailError(null);
              }}
            >
              <Tabs.ListContainer>
                <Tabs.List aria-label="Token 统计维度">
                  <Tabs.Tab id="task">
                    {SCOPE_LABEL.task}
                    <Tabs.Indicator />
                  </Tabs.Tab>
                  <Tabs.Tab id="conversation">
                    {SCOPE_LABEL.conversation}
                    <Tabs.Indicator />
                  </Tabs.Tab>
                </Tabs.List>
              </Tabs.ListContainer>
            </Tabs>
            <div className="ml-auto flex items-center gap-2">
              <TagChip tone="default">记录 {fmtNumber(stats.data?.records ?? 0)} 条</TagChip>
              <TagChip tone="accent">
                {scope === "task" ? "每行 = 单个任务" : "每行 = 单次对话"}
              </TagChip>
            </div>
          </Toolbar>
        </div>
        <DataTable
          ariaLabel="Token 用量汇总"
          columns={summaryColumns}
          empty={{
            icon: <Wallet className="size-5" />,
            title: "暂无记录",
            hint:
              scope === "task"
                ? "在「AI 分析」页发起分析、执行技能包或运行扫描的 AI 阶段后，会自动生成任务维度 Token 记录。"
                : "Go 后端当前仅写入任务维度记录，对话维度待后端接入会话记账后展示。",
          }}
          error={list.error}
          getRowId={(row) => row.scope_id}
          isLoading={list.loading}
          onRetry={() => void list.reload()}
          rows={rows}
        />
      </Panel>

      <Panel
        description="点击上方行的「明细」查看该任务 / 对话的逐条 Token 记录。"
        padded={false}
        title={
          <span className="flex items-center gap-2">
            单条明细
            {selectedId ? <TagChip tone="accent">{selectedId}</TagChip> : null}
          </span>
        }
      >
        {!selectedId ? (
          <EmptyState
            hint="选择上方任意一行后，这里会展示该任务 / 对话每一次调用的 Token 明细。"
            title="选择一条记录查看明细…"
          />
        ) : detailLoading ? (
          <LoadingBlock label="加载 Token 明细…" />
        ) : detailError ? (
          <EmptyState
            action={
              <Button
                size="sm"
                variant="secondary"
                onPress={() => {
                  const row = rows.find((item) => item.scope_id === selectedId);
                  if (row) void openDetail(row);
                }}
              >
                <ArrowRotateLeft className="size-4" />
                重试
              </Button>
            }
            hint={detailError}
            title="明细加载失败"
          />
        ) : detail ? (
          <>
            <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-b border-separator px-4 py-3 text-sm">
              <span className="text-muted">
                {SCOPE_LABEL[scope]}合计{" "}
                <span className="tabular font-semibold text-foreground">{fmtNumber(detail.total_tokens)}</span> Tokens
              </span>
              <span className="text-xs text-muted">
                输入 <span className="tabular text-accent">{fmtNumber(detail.prompt_tokens)}</span> / 输出{" "}
                <span className="tabular">{fmtNumber(detail.completion_tokens)}</span>
              </span>
              <span className="ml-auto text-xs text-muted">共 {fmtNumber(detail.records.length)} 条调用记录</span>
            </div>
            <DataTable
              ariaLabel="Token 调用明细"
              columns={detailColumns}
              empty={{
                title: "暂无调用明细",
                hint: "该维度下尚未记录逐条调用。",
              }}
              getRowId={(record) => record.id ?? `${recordTime(record)}-${record.total_tokens ?? 0}`}
              rows={[...detail.records].sort((a, b) => recordTime(b).localeCompare(recordTime(a)))}
            />
          </>
        ) : null}
      </Panel>

      <p className="text-center text-xs text-muted">
        说明：无 API Key 的模拟模式下 Token 为估算值；Go 后端当前仅在任务维度记账（AI 分析 / 报告生成）。
      </p>
    </PageContainer>
  );
}
