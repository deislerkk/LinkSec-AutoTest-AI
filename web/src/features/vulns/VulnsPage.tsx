import { useMemo, useState } from "react";
import { Button, ListBox, Select, Tabs, toast } from "@heroui/react";
import { Bug, Sparkles } from "@gravity-ui/icons";
import { useNavigate } from "react-router-dom";

import {
  DataTable,
  DetailList,
  ModalShell,
  Mono,
  PageContainer,
  PageHeader,
  Panel,
  SearchInput,
  SectionLabel,
  SeverityChip,
  TagChip,
  Toolbar,
} from "@/components/ui";
import { useAuth } from "@/lib/auth";
import { api, ApiError, errorMessage } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import { useAsyncData } from "@/lib/hooks";

export interface Vuln {
  id: string;
  scan_id?: string;
  name: string;
  cve?: string;
  cvss?: number;
  severity: string;
  service?: string;
  host: string;
  description?: string;
  remediation?: string;
  status?: string;
  source?: string;
  discovered_at?: string;
}

type SeverityFilter = "all" | "critical" | "high" | "medium" | "low";
type SortKey = "risk" | "time";
type StatusTone = "default" | "accent" | "success" | "danger";

const FILTERS: { id: SeverityFilter; label: string }[] = [
  { id: "all", label: "全部" },
  { id: "critical", label: "严重" },
  { id: "high", label: "高危" },
  { id: "medium", label: "中危" },
  { id: "low", label: "低危" },
];

const SORT_OPTIONS: { id: SortKey; label: string }[] = [
  { id: "risk", label: "风险降序" },
  { id: "time", label: "最新发现" },
];

const STATUS_ORDER = ["detected", "confirmed", "exploited", "remediated"] as const;

const STATUS_FLOW: Record<string, string[]> = {
  detected: ["confirmed", "remediated"],
  confirmed: ["exploited", "remediated", "detected"],
  exploited: ["remediated", "confirmed"],
  remediated: ["detected"],
};

const STATUS_META: Record<string, { label: string; tone: StatusTone }> = {
  detected: { label: "已检测", tone: "default" },
  confirmed: { label: "已确认", tone: "accent" },
  exploited: { label: "已验证利用", tone: "danger" },
  remediated: { label: "已修复", tone: "success" },
};

function timeValue(value?: string | null): number {
  if (!value) return 0;
  const normalized = value.includes("T") ? value : value.replace(" ", "T");
  const time = new Date(normalized).getTime();
  return Number.isNaN(time) ? 0 : time;
}

function cvssClass(cvss?: number): string {
  const value = cvss ?? 0;
  if (value >= 9) return "text-danger";
  if (value >= 7) return "text-warning";
  return "text-accent";
}

function statusMeta(status?: string): { label: string; tone: StatusTone } {
  return STATUS_META[status ?? "detected"] ?? { label: status ?? "—", tone: "default" };
}

/** 写操作失败提示：202 统一按“已提交审批”处理（后端审批门控）。 */
function toastWriteFailure(error: unknown, fallback: string) {
  if (error instanceof ApiError && error.status === 202) {
    toast.info("已提交审批，等待管理员处理", { description: fallback });
    return;
  }
  toast.danger(fallback, { description: errorMessage(error) });
}

export function VulnsPage() {
  const navigate = useNavigate();
  const { user } = useAuth();
  const canWrite = user?.role === "admin" || user?.role === "operator";

  const [filter, setFilter] = useState<SeverityFilter>("all");
  const [sort, setSort] = useState<SortKey>("risk");
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [statusPending, setStatusPending] = useState<string | null>(null);

  const { data, loading, error, reload } = useAsyncData<{ data?: Vuln[]; total?: number }>(
    () => api<{ data?: Vuln[]; total?: number }>("/vulnerabilities", { query: { per_page: 100 } }),
    [],
  );

  const vulns = useMemo(() => {
    const list = [...(data?.data ?? [])];
    return list.sort((a, b) => {
      if (sort === "risk") {
        const diff = (b.cvss ?? 0) - (a.cvss ?? 0);
        if (diff !== 0) return diff;
      }
      const timeDiff = timeValue(b.discovered_at) - timeValue(a.discovered_at);
      if (timeDiff !== 0) return timeDiff;
      return a.id.localeCompare(b.id);
    });
  }, [data, sort]);

  const counts = useMemo(() => {
    const result: Record<SeverityFilter, number> = {
      all: vulns.length,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    };
    for (const vuln of vulns) {
      if (vuln.severity in result) {
        result[vuln.severity as SeverityFilter] += 1;
      }
    }
    return result;
  }, [vulns]);

  const rowsFor = (severity: SeverityFilter) => {
    const keyword = query.trim().toLowerCase();
    return vulns.filter((vuln) => {
      if (severity !== "all" && vuln.severity !== severity) return false;
      if (!keyword) return true;
      const haystack = [vuln.name, vuln.cve, vuln.host, vuln.service, vuln.source]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return haystack.includes(keyword);
    });
  };

  const selected = useMemo(
    () => vulns.find((vuln) => vuln.id === selectedId) ?? null,
    [selectedId, vulns],
  );

  const changeStatus = async (status: string) => {
    if (!selected) return;
    const vulnId = selected.id;
    setStatusPending(status);
    try {
      await api(`/vulnerabilities/${encodeURIComponent(vulnId)}/status`, {
        method: "POST",
        body: { status },
      });
      toast.success("漏洞状态已更新", {
        description: `当前状态：${statusMeta(status).label}`,
      });
      setSelectedId(null);
      await reload(true);
    } catch (err) {
      toastWriteFailure(err, "状态更新失败");
    } finally {
      setStatusPending(null);
    }
  };

  const analyzeWithAi = () => {
    if (!selected) return;
    const prompt = `请深度分析漏洞 ${selected.cve || "（无编号）"}（${selected.name}），目标 ${selected.host}，评估利用可行性`;
    setSelectedId(null);
    navigate("/ai", { state: { prompt } });
  };

  const columns = [
    {
      id: "severity",
      header: "风险等级",
      cell: (row: Vuln) => <SeverityChip severity={row.severity} />,
    },
    {
      id: "name",
      header: "漏洞名称",
      isRowHeader: true,
      cell: (row: Vuln) => (
        <span className="text-sm font-medium text-foreground">{row.name || "—"}</span>
      ),
    },
    {
      id: "host",
      header: "主机 / 服务",
      cell: (row: Vuln) => (
        <div className="min-w-0">
          <p className="mono-value text-foreground">{row.host || "—"}</p>
          {row.service ? <p className="mt-0.5 text-xs text-muted">{row.service}</p> : null}
        </div>
      ),
    },
    {
      id: "cve",
      header: "CVE",
      cell: (row: Vuln) => <span className="mono-value">{row.cve || "—"}</span>,
    },
    {
      id: "cvss",
      header: "CVSS",
      cell: (row: Vuln) => (
        <span className={`tabular text-sm font-semibold ${cvssClass(row.cvss)}`}>
          {row.cvss ?? "—"}
        </span>
      ),
    },
    {
      id: "source",
      header: "来源",
      cell: (row: Vuln) => <TagChip tone="default">{row.source || "nmap"}</TagChip>,
    },
    {
      id: "status",
      header: "状态",
      cell: (row: Vuln) => {
        const meta = statusMeta(row.status);
        return <TagChip tone={meta.tone}>{meta.label}</TagChip>;
      },
    },
    {
      id: "actions",
      header: "操作",
      className: "w-[1%] whitespace-nowrap",
      cell: (row: Vuln) => (
        <Button size="sm" variant="tertiary" onPress={() => setSelectedId(row.id)}>
          详情
        </Button>
      ),
    },
  ];

  const renderTable = (severity: SeverityFilter) => (
    <DataTable
      ariaLabel={`${FILTERS.find((item) => item.id === severity)?.label ?? "全部"}漏洞列表`}
      columns={columns}
      empty={{
        icon: <Bug className="size-5" />,
        title: "暂无漏洞数据",
        hint: "完成一次扫描后，工具发现的漏洞会自动登记到漏洞台账。",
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
      rows={rowsFor(severity)}
    />
  );

  return (
    <PageContainer>
      <PageHeader
        actions={canWrite ? undefined : <TagChip tone="default">只读模式</TagChip>}
        description={`共发现 ${vulns.length} 个漏洞；按严重度筛选、查看详情并推进状态流转`}
        title="漏洞管理"
      />

      <Panel
        actions={
          <Button size="sm" variant="tertiary" onPress={() => navigate("/scans")}>
            扫描任务
          </Button>
        }
        description="状态流转：已检测 → 已确认 → 已验证利用 → 已修复"
        padded={false}
        title="漏洞清单"
      >
        <div className="border-b border-separator px-4 py-3">
          <Toolbar>
            <SearchInput
              ariaLabel="搜索漏洞"
              onChange={setQuery}
              placeholder="搜索漏洞名称、CVE、主机或来源…"
              value={query}
            />
            <Select
              aria-label="排序方式"
              className="w-40"
              selectedKey={sort}
              onSelectionChange={(key) => setSort(String(key) as SortKey)}
            >
              <Select.Trigger>
                <Select.Value />
                <Select.Indicator />
              </Select.Trigger>
              <Select.Popover>
                <ListBox>
                  {SORT_OPTIONS.map((item) => (
                    <ListBox.Item id={item.id} key={item.id} textValue={item.label}>
                      {item.label}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                  ))}
                </ListBox>
              </Select.Popover>
            </Select>
            <span className="text-xs text-muted">
              {`筛选结果 ${rowsFor(filter).length} / ${vulns.length} 条`}
            </span>
          </Toolbar>
        </div>

        <Tabs
          selectedKey={filter}
          onSelectionChange={(key) => setFilter(String(key) as SeverityFilter)}
        >
          <Tabs.ListContainer className="px-4 pt-2">
            <Tabs.List aria-label="按风险等级筛选漏洞">
              {FILTERS.map((item) => (
                <Tabs.Tab id={item.id} key={item.id}>
                  {`${item.label}（${counts[item.id]}）`}
                  <Tabs.Indicator />
                </Tabs.Tab>
              ))}
            </Tabs.List>
          </Tabs.ListContainer>
          {FILTERS.map((item) => (
            <Tabs.Panel className="pt-0" id={item.id} key={item.id}>
              {renderTable(item.id)}
            </Tabs.Panel>
          ))}
        </Tabs>
      </Panel>

      <ModalShell
        description={
          selected
            ? `${STATUS_META[selected.status ?? "detected"]?.label ?? selected.status ?? "—"} · 来源 ${selected.source || "nmap"} · 发现于 ${fmtDateTime(selected.discovered_at)}`
            : undefined
        }
        footer={
          selected ? (
            <div className="flex w-full items-center justify-between gap-2">
              <span className="text-xs text-muted">
                {canWrite ? "状态变更会记录审计日志" : "当前角色仅可查看，无法修改状态"}
              </span>
              <div className="flex items-center gap-2">
                <Button variant="secondary" onPress={() => setSelectedId(null)}>
                  关闭
                </Button>
                {canWrite ? (
                  <Button variant="primary" onPress={analyzeWithAi}>
                    <Sparkles className="size-4" />
                    AI 深度分析
                  </Button>
                ) : null}
              </div>
            </div>
          ) : undefined
        }
        isOpen={Boolean(selected)}
        onOpenChange={(open) => {
          if (!open) setSelectedId(null);
        }}
        size="lg"
        title={selected?.name ?? "漏洞详情"}
      >
        {selected ? (
          <div className="flex flex-col gap-5">
            <DetailList
              columns={2}
              items={[
                { label: "风险等级", value: <SeverityChip severity={selected.severity} /> },
                {
                  label: "CVSS 评分",
                  value: (
                    <span className={`tabular text-sm font-semibold ${cvssClass(selected.cvss)}`}>
                      {selected.cvss ?? "—"}
                    </span>
                  ),
                },
                { label: "目标主机", value: <Mono>{selected.host || "—"}</Mono> },
                {
                  label: "服务端口",
                  value: selected.service ? <Mono>{selected.service}</Mono> : "—",
                },
              ]}
            />

            <div>
              <SectionLabel>CVE 编号</SectionLabel>
              <p className="mono-value mt-1 text-foreground">{selected.cve || "—"}</p>
            </div>

            <div>
              <SectionLabel>漏洞描述</SectionLabel>
              <p className="mt-1 text-sm leading-relaxed text-foreground">
                {selected.description || "—"}
              </p>
            </div>

            <div>
              <SectionLabel>修复建议</SectionLabel>
              <div className="mt-1 rounded-lg border border-separator bg-default/40 px-3 py-2.5 text-sm leading-relaxed text-foreground">
                {selected.remediation || "—"}
              </div>
            </div>

            <div>
              <SectionLabel>
                {`状态流转（当前：${statusMeta(selected.status).label}）`}
              </SectionLabel>
              <div className="mt-2 flex flex-wrap gap-2">
                {STATUS_ORDER.map((status) => {
                  const currentStatus = selected.status ?? "detected";
                  const isCurrent = currentStatus === status;
                  const canTransition = (STATUS_FLOW[currentStatus] ?? []).includes(status);
                  return (
                    <Button
                      isDisabled={!canWrite || statusPending !== null || (!isCurrent && !canTransition)}
                      key={status}
                      size="sm"
                      variant={isCurrent ? "primary" : canTransition ? "secondary" : "tertiary"}
                      onPress={() => void changeStatus(status)}
                    >
                      {STATUS_META[status].label}
                      {isCurrent ? " ✓" : ""}
                    </Button>
                  );
                })}
              </div>
              {!canWrite ? (
                <p className="mt-2 text-xs text-muted">观察员角色不可修改漏洞状态。</p>
              ) : null}
            </div>
          </div>
        ) : null}
      </ModalShell>
    </PageContainer>
  );
}
