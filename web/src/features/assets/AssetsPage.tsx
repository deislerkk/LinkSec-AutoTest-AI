import { useMemo, useState } from "react";
import {
  Button,
  Checkbox,
  Input,
  Label,
  ListBox,
  Select,
  TextArea,
  TextField,
  toast,
} from "@heroui/react";
import {
  ArrowDownToLine,
  ArrowUpFromSquare,
  CodeMerge,
  Cube,
  Eye,
  Globe,
  Link,
  Pencil,
  PlugConnection,
  Plus,
  Server,
  TrashBin,
} from "@gravity-ui/icons";

import {
  ConfirmDialog,
  DataTable,
  DetailList,
  IdentityCell,
  ModalShell,
  OverflowMenu,
  PageContainer,
  PageHeader,
  Panel,
  SearchInput,
  StatCard,
  TagChip,
  Toolbar,
  type DataTableColumn,
  type OverflowAction,
} from "@/components/ui";
import { api, apiSilent, errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { fmtDateTime } from "@/lib/format";
import { SCAN_STATUS_LABEL } from "@/lib/labels";
import { useAsyncData } from "@/lib/hooks";

type Tone = "accent" | "default" | "success" | "warning" | "danger";

const ASSET_TYPE_OPTIONS = [
  { id: "domain", label: "域名" },
  { id: "ip", label: "IP" },
  { id: "port", label: "端口" },
  { id: "service", label: "服务" },
];

const ASSET_TYPE_LABEL: Record<string, string> = {
  domain: "域名",
  ip: "IP",
  port: "端口",
  service: "服务",
  url: "URL",
  host: "主机",
};

const RISK_OPTIONS = [
  { id: "high", label: "高风险" },
  { id: "medium", label: "中风险" },
  { id: "low", label: "低风险" },
  { id: "unknown", label: "未知" },
];

const RISK_LABEL: Record<string, string> = {
  high: "高风险",
  medium: "中风险",
  low: "低风险",
  unknown: "未知",
};

const RISK_TONE: Record<string, Tone> = {
  high: "danger",
  medium: "warning",
  low: "accent",
  unknown: "default",
};

const STATUS_LABEL: Record<string, string> = {
  active: "在线",
  offline: "离线",
  unknown: "未知",
};

const STATUS_TONE: Record<string, Tone> = {
  active: "success",
  offline: "default",
  unknown: "default",
};

interface Asset {
  id: string;
  type: string;
  value: string;
  owner?: string;
  business?: string;
  risk?: string;
  status?: string;
  tags?: string[];
  notes?: string;
  scan_ids?: string[];
  scan_count?: number;
  last_scan?: string | null;
  vuln_ids?: string[];
  created_at?: string;
  updated_at?: string;
}

interface AssetListResponse {
  data?: Asset[];
  total?: number;
  page?: number;
  pages?: number;
  per_page?: number;
}

interface AssetStats {
  total?: number;
  by_type?: Record<string, number>;
  by_risk?: Record<string, number>;
  scanned?: number;
  with_vulns?: number;
}

interface VulnRef {
  id: string;
  name?: string;
  severity?: string;
  cve?: string;
}

interface ScanRef {
  id: string;
  target?: string;
  status?: string;
  started_at?: string;
}

interface AssetBundle {
  assets: Asset[];
  stats: AssetStats | null;
  vulns: VulnRef[];
  scans: ScanRef[];
}

interface AssetForm {
  type: string;
  value: string;
  owner: string;
  business: string;
  risk: string;
  tags: string;
  notes: string;
}

const EMPTY_FORM: AssetForm = {
  type: "ip",
  value: "",
  owner: "",
  business: "",
  risk: "unknown",
  tags: "",
  notes: "",
};

function splitTags(value: string, separator = ";"): string[] {
  return value
    .split(separator)
    .map((item) => item.trim())
    .filter(Boolean);
}

function downloadFile(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

function assetIcon(type: string) {
  switch (type) {
    case "domain":
      return <Globe />;
    case "ip":
      return <Server />;
    case "port":
      return <PlugConnection />;
    default:
      return <Cube />;
  }
}

function splitCsvLine(line: string): string[] {
  const cells: string[] = [];
  let current = "";
  let quoted = false;
  for (let index = 0; index < line.length; index += 1) {
    const char = line[index];
    if (quoted) {
      if (char === '"') {
        if (line[index + 1] === '"') {
          current += '"';
          index += 1;
        } else {
          quoted = false;
        }
      } else {
        current += char;
      }
    } else if (char === '"') {
      quoted = true;
    } else if (char === ",") {
      cells.push(current);
      current = "";
    } else {
      current += char;
    }
  }
  cells.push(current);
  return cells.map((cell) => cell.trim());
}

interface ImportRow {
  type: string;
  value: string;
  owner?: string;
  business?: string;
  risk?: string;
  tags?: string[];
  notes?: string;
}

function parseCsv(content: string): ImportRow[] {
  const lines = content
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  if (lines.length === 0) return [];
  const header = splitCsvLine(lines[0]).map((cell) => cell.toLowerCase());
  const hasHeader = header.includes("value");
  const columns = ["type", "value", "owner", "business", "risk", "tags", "notes"];
  const indexOf: Record<string, number> = {};
  if (hasHeader) {
    columns.forEach((column) => {
      indexOf[column] = header.indexOf(column);
    });
  } else {
    columns.forEach((column, index) => {
      indexOf[column] = index;
    });
  }
  const pick = (cells: string[], column: string): string => {
    const index = indexOf[column];
    if (index === undefined || index < 0) return "";
    return cells[index] ?? "";
  };
  return lines.slice(hasHeader ? 1 : 0).map((line) => {
    const cells = splitCsvLine(line);
    const rawTags = pick(cells, "tags");
    return {
      type: pick(cells, "type") || "ip",
      value: pick(cells, "value"),
      owner: pick(cells, "owner"),
      business: pick(cells, "business"),
      risk: pick(cells, "risk"),
      tags: rawTags
        ? rawTags
            .split(/[;|]/)
            .map((tag) => tag.trim())
            .filter(Boolean)
        : [],
      notes: pick(cells, "notes"),
    };
  });
}

function parseJson(content: string): ImportRow[] {
  const parsed: unknown = JSON.parse(content);
  const rows = Array.isArray(parsed)
    ? parsed
    : parsed && typeof parsed === "object" && Array.isArray((parsed as { assets?: unknown[] }).assets)
      ? (parsed as { assets: unknown[] }).assets
      : [];
  return rows.map((row) => {
    const item = (row ?? {}) as Record<string, unknown>;
    const tags = item.tags;
    return {
      type: String(item.type ?? "ip"),
      value: String(item.value ?? ""),
      owner: item.owner == null ? "" : String(item.owner),
      business: item.business == null ? "" : String(item.business),
      risk: item.risk == null ? "" : String(item.risk),
      tags: Array.isArray(tags)
        ? tags.map((tag) => String(tag)).filter(Boolean)
        : tags
          ? splitTags(String(tags))
          : [],
      notes: item.notes == null ? "" : String(item.notes),
    };
  });
}

function normalizeImportRows(rows: ImportRow[]): { items: ImportRow[]; skipped: number } {
  const validTypes = new Set(ASSET_TYPE_OPTIONS.map((option) => option.id));
  const items: ImportRow[] = [];
  let skipped = 0;
  rows.forEach((row) => {
    const type = row.type.trim().toLowerCase();
    const value = row.value.trim();
    if (!validTypes.has(type) || !value) {
      skipped += 1;
      return;
    }
    items.push({
      type,
      value,
      owner: row.owner?.trim() ?? "",
      business: row.business?.trim() ?? "",
      risk: row.risk?.trim() || "unknown",
      tags: row.tags ?? [],
      notes: row.notes?.trim() ?? "",
    });
  });
  return { items, skipped };
}

function SelectControl<T extends string>({
  label,
  value,
  onChange,
  options,
  className,
}: {
  label: string;
  value: T;
  onChange: (value: T) => void;
  options: ReadonlyArray<{ id: string; label: string }>;
  className?: string;
}) {
  return (
    <Select
      aria-label={label}
      className={className ?? "w-full sm:w-40"}
      selectedKey={value}
      onSelectionChange={(key) => onChange(String(key) as T)}
    >
      <Select.Trigger>
        <Select.Value />
        <Select.Indicator />
      </Select.Trigger>
      <Select.Popover>
        <ListBox>
          {options.map((option) => (
            <ListBox.Item id={option.id} key={option.id} textValue={option.label}>
              {option.label}
              <ListBox.ItemIndicator />
            </ListBox.Item>
          ))}
        </ListBox>
      </Select.Popover>
    </Select>
  );
}

export function AssetsPage() {
  const { user } = useAuth();
  const role = user?.role ?? "viewer";
  const canWrite = role === "admin" || role === "operator";

  const [typeFilter, setTypeFilter] = useState("all");
  const [riskFilter, setRiskFilter] = useState("all");
  const [query, setQuery] = useState("");

  const [formOpen, setFormOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [form, setForm] = useState<AssetForm>(EMPTY_FORM);
  const [submitting, setSubmitting] = useState(false);

  const [detailId, setDetailId] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Asset | null>(null);
  const [deleting, setDeleting] = useState(false);

  const [importOpen, setImportOpen] = useState(false);
  const [importFormat, setImportFormat] = useState("csv");
  const [importContent, setImportContent] = useState("");
  const [importing, setImporting] = useState(false);

  const [mergeOpen, setMergeOpen] = useState(false);
  const [mergeSelection, setMergeSelection] = useState<string[]>([]);
  const [mergeTarget, setMergeTarget] = useState("");
  const [mergeConfirmOpen, setMergeConfirmOpen] = useState(false);
  const [merging, setMerging] = useState(false);

  const [linkAssetId, setLinkAssetId] = useState<string | null>(null);
  const [linkKind, setLinkKind] = useState<"vuln" | "scan" | null>(null);
  const [linkValue, setLinkValue] = useState("");
  const [linking, setLinking] = useState(false);

  const { data, loading, error, reload } = useAsyncData<AssetBundle>(async () => {
    const [list, stats, vulnResponse, scans] = await Promise.all([
      api<AssetListResponse>("/assets", { query: { per_page: 500 } }),
      apiSilent<AssetStats>("/assets/stats"),
      apiSilent<{ data?: VulnRef[] }>("/vulnerabilities", { query: { per_page: 200 } }),
      apiSilent<ScanRef[]>("/scans"),
    ]);
    return {
      assets: list.data ?? [],
      stats,
      vulns: vulnResponse?.data ?? [],
      scans: scans ?? [],
    };
  }, []);

  const assets = data?.assets ?? [];
  const vulns = data?.vulns ?? [];
  const scans = data?.scans ?? [];

  const sortedAssets = useMemo(
    () => [...assets].sort((a, b) => (b.created_at ?? "").localeCompare(a.created_at ?? "")),
    [assets],
  );

  const filteredAssets = useMemo(() => {
    const keyword = query.trim().toLowerCase();
    return sortedAssets.filter((asset) => {
      if (typeFilter !== "all" && asset.type !== typeFilter) return false;
      if (riskFilter !== "all" && asset.risk !== riskFilter) return false;
      if (!keyword) return true;
      const haystack = [asset.value, asset.owner, asset.business, (asset.tags ?? []).join(" ")]
        .join(" ")
        .toLowerCase();
      return haystack.includes(keyword);
    });
  }, [sortedAssets, typeFilter, riskFilter, query]);

  const stats = useMemo(() => {
    const byRisk = data?.stats?.by_risk ?? {};
    const byType = data?.stats?.by_type ?? {};
    const highRisk = byRisk.high ?? assets.filter((asset) => asset.risk === "high").length;
    const scanned =
      data?.stats?.scanned ?? assets.filter((asset) => (asset.scan_count ?? 0) > 0).length;
    const withVulns =
      data?.stats?.with_vulns ?? assets.filter((asset) => (asset.vuln_ids ?? []).length > 0).length;
    const domain = byType.domain ?? assets.filter((asset) => asset.type === "domain").length;
    return {
      total: data?.stats?.total ?? assets.length,
      highRisk,
      scanned,
      withVulns,
      domain,
    };
  }, [assets, data?.stats]);

  const detailAsset = detailId ? (assets.find((asset) => asset.id === detailId) ?? null) : null;
  const linkAsset = linkAssetId ? (assets.find((asset) => asset.id === linkAssetId) ?? null) : null;

  const vulnById = useMemo(() => {
    const map = new Map<string, VulnRef>();
    vulns.forEach((vuln) => map.set(vuln.id, vuln));
    return map;
  }, [vulns]);

  const scanById = useMemo(() => {
    const map = new Map<string, ScanRef>();
    scans.forEach((scan) => map.set(scan.id, scan));
    return map;
  }, [scans]);

  const openCreate = () => {
    setEditingId(null);
    setForm(EMPTY_FORM);
    setFormOpen(true);
  };

  const openEdit = (asset: Asset) => {
    setEditingId(asset.id);
    setForm({
      type: asset.type ?? "ip",
      value: asset.value ?? "",
      owner: asset.owner ?? "",
      business: asset.business ?? "",
      risk: asset.risk ?? "unknown",
      tags: (asset.tags ?? []).join(";"),
      notes: asset.notes ?? "",
    });
    setFormOpen(true);
  };

  const submitForm = async () => {
    const value = form.value.trim();
    if (!value) {
      toast.warning("资产值不能为空");
      return;
    }
    setSubmitting(true);
    try {
      const body = {
        type: form.type,
        value,
        owner: form.owner.trim(),
        business: form.business.trim(),
        risk: form.risk,
        tags: splitTags(form.tags),
        notes: form.notes.trim(),
      };
      if (editingId) {
        await api(`/assets/${encodeURIComponent(editingId)}`, { method: "PUT", body });
        toast.success("资产已更新");
      } else {
        const result = await api<{ duplicate?: boolean }>("/assets", { method: "POST", body });
        if (result?.duplicate) toast.warning("该资产已存在（自动去重）");
        else toast.success("资产已新增");
      }
      setFormOpen(false);
      await reload(true);
    } catch (err) {
      toast.danger("保存失败", { description: errorMessage(err) });
    } finally {
      setSubmitting(false);
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await api(`/assets/${encodeURIComponent(deleteTarget.id)}`, { method: "DELETE" });
      toast.success("已删除");
      setDeleteTarget(null);
      await reload(true);
    } catch (err) {
      toast.danger("删除失败", { description: errorMessage(err) });
    } finally {
      setDeleting(false);
    }
  };

  const submitImport = async () => {
    setImporting(true);
    try {
      const rows = importFormat === "json" ? parseJson(importContent) : parseCsv(importContent);
      const { items, skipped } = normalizeImportRows(rows);
      if (items.length === 0) {
        toast.warning("导入内容中没有有效资产（需 type 与 value）");
        return;
      }
      const result = await api<{
        created?: number;
        imported?: number;
        duplicates?: number;
        duplicated?: number;
      }>("/assets/import", { method: "POST", body: { items } });
      const created = result?.created ?? result?.imported ?? 0;
      const duplicated = result?.duplicates ?? result?.duplicated ?? 0;
      toast.success(`导入完成：新增 ${created}，去重 ${duplicated}`, {
        description: skipped > 0 ? `另有 ${skipped} 行格式无效已跳过。` : undefined,
      });
      setImportOpen(false);
      setImportContent("");
      await reload(true);
    } catch (err) {
      toast.danger("导入失败", { description: errorMessage(err) });
    } finally {
      setImporting(false);
    }
  };

  const exportJson = async () => {
    try {
      const result = await api<{ items?: Asset[]; exported_at?: string }>("/assets/export");
      const items = result?.items ?? (Array.isArray(result) ? (result as unknown as Asset[]) : []);
      downloadFile("assets.json", JSON.stringify(items, null, 2), "application/json;charset=utf-8");
      toast.success("已导出 JSON", { description: `共 ${items.length} 条资产。` });
    } catch (err) {
      toast.danger("导出失败", { description: errorMessage(err) });
    }
  };

  const toggleMergeSelection = (id: string, selected: boolean) => {
    setMergeSelection((previous) => {
      const next = selected ? [...previous, id] : previous.filter((item) => item !== id);
      if (!next.includes(mergeTarget)) setMergeTarget(next[0] ?? "");
      return next;
    });
  };

  const submitMerge = async () => {
    if (!mergeTarget) {
      toast.warning("请选择合并后的目标资产");
      return;
    }
    setMerging(true);
    try {
      await api("/assets/merge", {
        method: "POST",
        body: {
          source_ids: mergeSelection.filter((id) => id !== mergeTarget),
          target_id: mergeTarget,
        },
      });
      toast.success("资产已合并");
      setMergeConfirmOpen(false);
      setMergeOpen(false);
      setMergeSelection([]);
      await reload(true);
    } catch (err) {
      toast.danger("合并失败", { description: errorMessage(err) });
    } finally {
      setMerging(false);
    }
  };

  const openLink = (kind: "vuln" | "scan", assetId: string) => {
    setLinkAssetId(assetId);
    setLinkValue("");
    setLinkKind(kind);
  };

  const closeLink = () => {
    setLinkKind(null);
    setLinkAssetId(null);
    setLinkValue("");
  };

  const submitLink = async () => {
    if (!linkAsset) return;
    if (!linkValue) {
      toast.warning(linkKind === "vuln" ? "请选择要关联的漏洞" : "请选择要关联的扫描");
      return;
    }
    setLinking(true);
    try {
      if (linkKind === "vuln") {
        await api(`/assets/${encodeURIComponent(linkAsset.id)}/link-vuln`, {
          method: "POST",
          body: { vuln_id: linkValue },
        });
        toast.success("已关联漏洞");
      } else {
        await api(`/assets/${encodeURIComponent(linkAsset.id)}/link-scan`, {
          method: "POST",
          body: { scan_id: linkValue },
        });
        toast.success("已关联扫描");
      }
      closeLink();
      await reload(true);
    } catch (err) {
      toast.danger("关联失败", { description: errorMessage(err) });
    } finally {
      setLinking(false);
    }
  };

  const columns: DataTableColumn<Asset>[] = [
    {
      id: "asset",
      header: "资产",
      isRowHeader: true,
      cell: (asset) => (
        <IdentityCell
          description={`${ASSET_TYPE_LABEL[asset.type] ?? asset.type}${asset.owner ? ` · ${asset.owner}` : ""}`}
          icon={assetIcon(asset.type)}
          name={asset.value}
        />
      ),
    },
    {
      id: "type",
      header: "类型",
      cell: (asset) => <TagChip>{ASSET_TYPE_LABEL[asset.type] ?? asset.type}</TagChip>,
    },
    {
      id: "owner",
      header: "负责人",
      cell: (asset) => <span className="text-sm text-muted">{asset.owner || "—"}</span>,
    },
    {
      id: "business",
      header: "业务",
      cell: (asset) => <span className="text-sm text-muted">{asset.business || "—"}</span>,
    },
    {
      id: "risk",
      header: "风险",
      cell: (asset) => (
        <TagChip tone={RISK_TONE[asset.risk ?? "unknown"] ?? "default"}>
          {RISK_LABEL[asset.risk ?? "unknown"] ?? asset.risk ?? "未知"}
        </TagChip>
      ),
    },
    {
      id: "scan",
      header: "扫描覆盖",
      cell: (asset) => (
        <span className="text-sm text-muted">
          {asset.scan_count ? `${asset.scan_count} 次` : "未扫描"}
        </span>
      ),
    },
    {
      id: "vulns",
      header: "关联漏洞",
      cell: (asset) => {
        const count = (asset.vuln_ids ?? []).length;
        return (
          <span
            className={
              count > 0 ? "tabular text-sm font-medium text-danger" : "tabular text-sm text-muted"
            }
          >
            {count}
          </span>
        );
      },
    },
    {
      id: "actions",
      header: "操作",
      className: "w-10",
      cell: (asset) => {
        const actions: OverflowAction[] = [{ id: "detail", label: "查看详情", icon: <Eye /> }];
        if (canWrite) {
          actions.push(
            { id: "edit", label: "编辑", icon: <Pencil /> },
            { id: "link-vuln", label: "关联漏洞", icon: <Link /> },
            { id: "link-scan", label: "关联扫描", icon: <ArrowUpFromSquare /> },
            { id: "delete", label: "删除", icon: <TrashBin />, danger: true },
          );
        }
        return (
          <OverflowMenu
            actions={actions}
            onAction={(actionId) => {
              if (actionId === "detail") setDetailId(asset.id);
              if (actionId === "edit") openEdit(asset);
              if (actionId === "delete") setDeleteTarget(asset);
              if (actionId === "link-vuln") openLink("vuln", asset.id);
              if (actionId === "link-scan") openLink("scan", asset.id);
            }}
          />
        );
      },
    },
  ];

  const unlinkedVulns = linkAsset
    ? vulns.filter((vuln) => !(linkAsset.vuln_ids ?? []).includes(vuln.id))
    : [];
  const unlinkedScans = linkAsset
    ? scans.filter((scan) => !(linkAsset.scan_ids ?? []).includes(scan.id))
    : [];

  return (
    <PageContainer>
      <PageHeader
        actions={
          <>
            <Button variant="secondary" onPress={() => void exportJson()}>
              <ArrowDownToLine className="size-4" />
              导出 JSON
            </Button>
            {canWrite ? (
              <Button variant="secondary" onPress={() => setImportOpen(true)}>
                <ArrowUpFromSquare className="size-4" />
                导入
              </Button>
            ) : null}
            {canWrite ? (
              <Button variant="primary" onPress={openCreate}>
                <Plus className="size-4" />
                新增资产
              </Button>
            ) : null}
          </>
        }
        description="域名 / IP / 端口 / 服务 统一归档，支持去重、扫描覆盖与漏洞关联"
        title="资产管理"
      />

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5">
        <StatCard hint="域名 / IP / 端口 / 服务" label="资产总数" tone="accent" value={stats.total} />
        <StatCard hint="需重点防护" label="高风险资产" tone="danger" value={stats.highRisk} />
        <StatCard hint="有扫描记录" label="已扫描覆盖" tone="accent" value={stats.scanned} />
        <StatCard hint="已关联漏洞" label="存在漏洞" tone="warning" value={stats.withVulns} />
        <StatCard hint="需重点梳理" label="域名资产" value={stats.domain} />
      </div>

      <Panel
        description={`共 ${filteredAssets.length} 条 · 搜索为本地筛选`}
        padded={false}
        title="资产台账"
      >
        <div className="flex flex-wrap items-center gap-2 border-b border-separator px-4 py-3">
          <SearchInput
            ariaLabel="搜索资产"
            className="w-full sm:w-72"
            placeholder="搜索：IP / 域名 / 负责人 / 业务 / 标签"
            value={query}
            onChange={setQuery}
          />
          <SelectControl
            label="类型筛选"
            options={[{ id: "all", label: "全部类型" }, ...ASSET_TYPE_OPTIONS]}
            value={typeFilter}
            onChange={setTypeFilter}
          />
          <SelectControl
            label="风险筛选"
            options={[{ id: "all", label: "全部风险" }, ...RISK_OPTIONS]}
            value={riskFilter}
            onChange={setRiskFilter}
          />
          <div className="ml-auto">
            <Toolbar>
              {canWrite ? (
                <Button
                  size="sm"
                  variant="tertiary"
                  onPress={() => {
                    setMergeSelection([]);
                    setMergeTarget("");
                    setMergeOpen(true);
                  }}
                >
                  <CodeMerge className="size-4" />
                  合并资产
                </Button>
              ) : null}
            </Toolbar>
          </div>
        </div>
        <DataTable
          ariaLabel="资产台账"
          columns={columns}
          empty={{
            icon: <Cube className="size-5" />,
            title: "暂无资产",
            hint: "点击右上角「新增资产」或「导入」登记目标资产。",
            action: canWrite ? (
              <Button size="sm" variant="secondary" onPress={openCreate}>
                新增资产
              </Button>
            ) : null,
          }}
          error={error}
          getRowId={(asset) => asset.id}
          isLoading={loading}
          onRetry={() => void reload()}
          rows={filteredAssets}
        />
      </Panel>

      <ModalShell
        footer={
          <>
            <Button isDisabled={submitting} variant="tertiary" onPress={() => setFormOpen(false)}>
              取消
            </Button>
            <Button isDisabled={submitting} variant="primary" onPress={() => void submitForm()}>
              {submitting ? "保存中…" : "保存"}
            </Button>
          </>
        }
        isOpen={formOpen}
        onOpenChange={setFormOpen}
        title={editingId ? "编辑资产" : "新增资产"}
      >
        <div className="flex flex-col gap-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <SelectControl
              className="w-full"
              label="类型"
              options={ASSET_TYPE_OPTIONS}
              value={form.type}
              onChange={(value) => setForm((previous) => ({ ...previous, type: value }))}
            />
            <TextField
              isRequired
              value={form.value}
              onChange={(value) => setForm((previous) => ({ ...previous, value }))}
            >
              <Label>资产值</Label>
              <Input placeholder="如 192.168.10.11 或 example.com" />
            </TextField>
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <TextField
              value={form.owner}
              onChange={(value) => setForm((previous) => ({ ...previous, owner: value }))}
            >
              <Label>负责人</Label>
              <Input placeholder="如 张三" />
            </TextField>
            <TextField
              value={form.business}
              onChange={(value) => setForm((previous) => ({ ...previous, business: value }))}
            >
              <Label>所属业务</Label>
              <Input placeholder="如 核心交易系统" />
            </TextField>
          </div>
          <SelectControl
            className="w-full"
            label="风险等级"
            options={RISK_OPTIONS}
            value={form.risk}
            onChange={(value) => setForm((previous) => ({ ...previous, risk: value }))}
          />
          <TextField
            value={form.tags}
            onChange={(value) => setForm((previous) => ({ ...previous, tags: value }))}
          >
            <Label>标签（分号分隔）</Label>
            <Input placeholder="如 DMZ;核心资产" />
          </TextField>
          <TextField
            value={form.notes}
            onChange={(value) => setForm((previous) => ({ ...previous, notes: value }))}
          >
            <Label>备注</Label>
            <TextArea className="w-full" placeholder="补充说明（可选）" rows={3} />
          </TextField>
        </div>
      </ModalShell>

      <ModalShell
        footer={
          <>
            <Button isDisabled={merging} variant="tertiary" onPress={() => setMergeOpen(false)}>
              取消
            </Button>
            <Button
              isDisabled={merging || mergeSelection.length < 2 || !mergeTarget}
              variant="primary"
              onPress={() => {
                setMergeOpen(false);
                setMergeConfirmOpen(true);
              }}
            >
              下一步
            </Button>
          </>
        }
        isOpen={mergeOpen}
        onOpenChange={setMergeOpen}
        size="lg"
        title="合并资产"
        description="选择至少两个资产，将其扫描记录与漏洞关联汇聚到目标资产后删除其余项。"
      >
        <div className="flex flex-col gap-4">
          <div className="max-h-72 overflow-y-auto rounded-lg border border-separator">
            {assets.length === 0 ? (
              <p className="px-3 py-6 text-center text-sm text-muted">暂无可合并资产</p>
            ) : (
              assets.map((asset) => (
                <div
                  className="flex items-center justify-between gap-3 border-b border-separator px-3 py-2 last:border-b-0"
                  key={asset.id}
                >
                  <Checkbox
                    isSelected={mergeSelection.includes(asset.id)}
                    onChange={(selected) => toggleMergeSelection(asset.id, selected)}
                  >
                    <Checkbox.Content>
                      <Checkbox.Control>
                        <Checkbox.Indicator />
                      </Checkbox.Control>
                      {asset.value}
                    </Checkbox.Content>
                  </Checkbox>
                  <TagChip>{ASSET_TYPE_LABEL[asset.type] ?? asset.type}</TagChip>
                </div>
              ))
            )}
          </div>
          <SelectControl
            className="w-full"
            label="目标资产"
            options={mergeSelection.map((id) => {
              const asset = assets.find((item) => item.id === id);
              return { id, label: asset?.value ?? id };
            })}
            value={mergeTarget}
            onChange={setMergeTarget}
          />
          <p className="text-xs text-muted">
            已选 {mergeSelection.length} 项；合并后其余资产将被删除，扫描次数取较大值，漏洞与标签合并取并集。
          </p>
        </div>
      </ModalShell>

      <ConfirmDialog
        confirmLabel="确认合并"
        description={
          mergeTarget
            ? `将以「${assets.find((asset) => asset.id === mergeTarget)?.value ?? mergeTarget}」为目标，合并其余 ${Math.max(mergeSelection.length - 1, 0)} 个资产并删除源资产。`
            : ""
        }
        isOpen={mergeConfirmOpen}
        isPending={merging}
        onConfirm={() => void submitMerge()}
        onOpenChange={(open) => {
          setMergeConfirmOpen(open);
          if (!open && !merging) setMergeOpen(false);
        }}
        title="确认合并资产？"
        tone="danger"
      />

      <ModalShell
        footer={
          <>
            <Button isDisabled={importing} variant="tertiary" onPress={() => setImportOpen(false)}>
              取消
            </Button>
            <Button
              isDisabled={importing || !importContent.trim()}
              variant="primary"
              onPress={() => void submitImport()}
            >
              {importing ? "导入中…" : "导入"}
            </Button>
          </>
        }
        isOpen={importOpen}
        onOpenChange={setImportOpen}
        size="lg"
        title="导入资产（CSV 或 JSON）"
        description="内容在浏览器内解析为资产条目后提交；Go 后端按 type + value 自动去重。"
      >
        <div className="flex flex-col gap-4">
          <SelectControl
            className="w-full"
            label="格式"
            options={[
              { id: "csv", label: "CSV（列：type,value,owner,business,risk,tags,notes）" },
              { id: "json", label: "JSON（[{type,value,…}]）" },
            ]}
            value={importFormat}
            onChange={setImportFormat}
          />
          <TextField value={importContent} onChange={setImportContent}>
            <Label>内容</Label>
            <TextArea
              className="w-full font-mono text-[13px]"
              placeholder={
                importFormat === "csv"
                  ? "type,value,owner,business,risk,tags,notes\nip,192.168.10.11,张三,核心交易系统,high,DMZ;核心资产,"
                  : '[{"type":"ip","value":"192.168.10.11","risk":"high","tags":["DMZ"]}]'
              }
              rows={8}
            />
          </TextField>
          <p className="text-xs text-muted">
            CSV 首行可为列名（缺省按 type,value,owner,business,risk,tags,notes 顺序）；tags 用分号分隔。
          </p>
        </div>
      </ModalShell>

      <ModalShell
        footer={
          <>
            <Button variant="tertiary" onPress={() => setDetailId(null)}>
              关闭
            </Button>
            {canWrite && detailAsset ? (
              <Button
                variant="primary"
                onPress={() => {
                  openEdit(detailAsset);
                }}
              >
                <Pencil className="size-4" />
                编辑
              </Button>
            ) : null}
          </>
        }
        isOpen={Boolean(detailAsset)}
        onOpenChange={(open) => {
          if (!open) setDetailId(null);
        }}
        size="lg"
        title="资产详情"
        description={detailAsset?.value}
      >
        {detailAsset ? (
          <div className="flex flex-col gap-5">
            <DetailList
              items={[
                { label: "类型", value: ASSET_TYPE_LABEL[detailAsset.type] ?? detailAsset.type },
                {
                  label: "风险",
                  value: (
                    <TagChip tone={RISK_TONE[detailAsset.risk ?? "unknown"] ?? "default"}>
                      {RISK_LABEL[detailAsset.risk ?? "unknown"] ?? "未知"}
                    </TagChip>
                  ),
                },
                {
                  label: "状态",
                  value: (
                    <TagChip tone={STATUS_TONE[detailAsset.status ?? "unknown"] ?? "default"}>
                      {STATUS_LABEL[detailAsset.status ?? "unknown"] ?? "未知"}
                    </TagChip>
                  ),
                },
                { label: "负责人", value: detailAsset.owner || "—" },
                { label: "所属业务", value: detailAsset.business || "—" },
                { label: "扫描覆盖", value: `${detailAsset.scan_count ?? 0} 次` },
                { label: "最近扫描", value: fmtDateTime(detailAsset.last_scan) },
                { label: "创建时间", value: fmtDateTime(detailAsset.created_at) },
                {
                  label: "标签",
                  value: (detailAsset.tags ?? []).length ? (
                    <span className="flex flex-wrap gap-1.5">
                      {(detailAsset.tags ?? []).map((tag) => (
                        <TagChip key={tag}>{tag}</TagChip>
                      ))}
                    </span>
                  ) : (
                    "—"
                  ),
                },
                { label: "备注", value: detailAsset.notes || "—", span: 1 },
              ]}
            />

            <div>
              <div className="mb-2 flex items-center justify-between gap-2">
                <p className="text-xs font-medium uppercase tracking-wide text-muted">关联漏洞</p>
                {canWrite ? (
                  <Button size="sm" variant="tertiary" onPress={() => openLink("vuln", detailAsset.id)}>
                    <Link className="size-3.5" />
                    关联漏洞
                  </Button>
                ) : null}
              </div>
              {(detailAsset.vuln_ids ?? []).length === 0 ? (
                <p className="rounded-lg border border-separator bg-default/40 px-3 py-2.5 text-sm text-muted">
                  暂无关联漏洞
                </p>
              ) : (
                <ul className="divide-y divide-separator rounded-lg border border-separator">
                  {(detailAsset.vuln_ids ?? []).map((vulnId) => {
                    const vuln = vulnById.get(vulnId);
                    return (
                      <li className="flex items-center gap-2 px-3 py-2" key={vulnId}>
                        {vuln ? (
                          <TagChip
                            tone={
                              vuln.severity === "critical"
                                ? "danger"
                                : vuln.severity === "high"
                                  ? "warning"
                                  : "accent"
                            }
                          >
                            {vuln.severity ?? "—"}
                          </TagChip>
                        ) : null}
                        <span className="text-sm text-foreground">{vuln?.name ?? "未登记漏洞"}</span>
                        <span className="mono-value ml-auto text-muted">{vuln?.cve ?? vulnId}</span>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>

            <div>
              <div className="mb-2 flex items-center justify-between gap-2">
                <p className="text-xs font-medium uppercase tracking-wide text-muted">关联扫描</p>
                {canWrite ? (
                  <Button size="sm" variant="tertiary" onPress={() => openLink("scan", detailAsset.id)}>
                    <ArrowUpFromSquare className="size-3.5" />
                    关联扫描
                  </Button>
                ) : null}
              </div>
              {(detailAsset.scan_ids ?? []).length === 0 ? (
                <p className="rounded-lg border border-separator bg-default/40 px-3 py-2.5 text-sm text-muted">
                  暂无关联扫描
                </p>
              ) : (
                <ul className="divide-y divide-separator rounded-lg border border-separator">
                  {(detailAsset.scan_ids ?? []).map((scanId) => {
                    const scan = scanById.get(scanId);
                    return (
                      <li className="flex items-center gap-2 px-3 py-2" key={scanId}>
                        <span className="text-sm text-foreground">{scan?.target ?? "扫描任务"}</span>
                        <span className="mono-value ml-auto text-muted">{scanId}</span>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </div>
        ) : null}
      </ModalShell>

      <ModalShell
        footer={
          <>
            <Button isDisabled={linking} variant="tertiary" onPress={closeLink}>
              取消
            </Button>
            <Button
              isDisabled={linking || !linkValue}
              variant="primary"
              onPress={() => void submitLink()}
            >
              {linking ? "关联中…" : "关联"}
            </Button>
          </>
        }
        isOpen={linkKind !== null}
        onOpenChange={(open) => {
          if (!open) closeLink();
        }}
        title={linkKind === "vuln" ? "关联漏洞" : "关联扫描"}
        description={linkAsset ? linkAsset.value : undefined}
      >
        {linkKind === "vuln" ? (
          unlinkedVulns.length === 0 ? (
            <p className="rounded-lg border border-separator bg-default/40 px-3 py-2.5 text-sm text-muted">
              没有可关联的漏洞（请先执行扫描产生漏洞记录）
            </p>
          ) : (
            <SelectControl
              className="w-full"
              label="选择漏洞"
              options={unlinkedVulns.map((vuln) => ({
                id: vuln.id,
                label: `${vuln.name ?? vuln.id}${vuln.cve ? ` · ${vuln.cve}` : ""}`,
              }))}
              value={linkValue}
              onChange={setLinkValue}
            />
          )
        ) : unlinkedScans.length === 0 ? (
          <p className="rounded-lg border border-separator bg-default/40 px-3 py-2.5 text-sm text-muted">
            没有可关联的扫描任务
          </p>
        ) : (
          <SelectControl
            className="w-full"
            label="选择扫描"
            options={unlinkedScans.map((scan) => ({
              id: scan.id,
              label: `${scan.target ?? scan.id}${scan.status ? `（${SCAN_STATUS_LABEL[scan.status] ?? scan.status}）` : ""}`,
            }))}
            value={linkValue}
            onChange={setLinkValue}
          />
        )}
      </ModalShell>

      <ConfirmDialog
        confirmLabel="删除"
        description={
          deleteTarget
            ? `确认删除该资产？「${deleteTarget.value}」的台账记录将被移除。`
            : ""
        }
        isOpen={Boolean(deleteTarget)}
        isPending={deleting}
        onConfirm={() => void confirmDelete()}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title="删除资产"
        tone="danger"
      />
    </PageContainer>
  );
}
