import { useMemo, useState } from "react";
import {
  Button,
  Input,
  Label,
  ListBox,
  Select,
  TextField,
  toast,
} from "@heroui/react";
import {
  ArrowUpFromSquare,
  Cube,
  Eye,
  Link,
  Plus,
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
  type DataTableColumn,
  type OverflowAction,
} from "@/components/ui";
import { api, apiSilent, errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { fmtDateTime } from "@/lib/format";
import { useAsyncData } from "@/lib/hooks";
import { COMPONENT_TYPE_LABEL, SCAN_STATUS_LABEL } from "@/lib/labels";

const COMPONENT_TYPE_OPTIONS = Object.entries(COMPONENT_TYPE_LABEL).map(([id, label]) => ({
  id,
  label,
}));

const SOURCE_LABEL: Record<string, string> = {
  scan: "扫描提取",
  manual: "手动录入",
};

interface HostRef {
  ip?: string;
  port?: number | string;
  service?: string;
  scan_id?: string;
}

interface Component {
  id: string;
  name: string;
  version?: string;
  type?: string;
  vendor?: string;
  source?: string;
  tags?: string[];
  notes?: string;
  hosts?: HostRef[];
  host?: string;
  port?: number | string;
  asset_ids?: string[];
  vuln_ids?: string[];
  created_at?: string;
  updated_at?: string;
}

interface ComponentStats {
  total?: number;
  with_vulns?: number;
  hosts_covered?: number;
  by_type?: Record<string, number>;
  by_host?: Record<string, number>;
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
}

interface ComponentBundle {
  components: Component[];
  stats: ComponentStats | null;
  vulns: VulnRef[];
  scans: ScanRef[];
}

interface ComponentForm {
  name: string;
  version: string;
  type: string;
  vendor: string;
}

const EMPTY_FORM: ComponentForm = {
  name: "",
  version: "",
  type: "web_server",
  vendor: "",
};

function hostsOf(component: Component): HostRef[] {
  if (Array.isArray(component.hosts)) return component.hosts;
  if (component.host) {
    return [{ ip: component.host, port: component.port, service: component.name }];
  }
  return [];
}

function typeLabel(type?: string): string {
  return COMPONENT_TYPE_LABEL[type ?? ""] ?? type ?? "其他";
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
      className={className ?? "w-full sm:w-44"}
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

export function ComponentsPage() {
  const { user } = useAuth();
  const role = user?.role ?? "viewer";
  const canManage = role === "admin";

  const [typeFilter, setTypeFilter] = useState("all");
  const [query, setQuery] = useState("");

  const [formOpen, setFormOpen] = useState(false);
  const [form, setForm] = useState<ComponentForm>(EMPTY_FORM);
  const [submitting, setSubmitting] = useState(false);

  const [detailId, setDetailId] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Component | null>(null);
  const [deleting, setDeleting] = useState(false);

  const [extractOpen, setExtractOpen] = useState(false);
  const [extractScanId, setExtractScanId] = useState("");
  const [extracting, setExtracting] = useState(false);

  const [linkOpen, setLinkOpen] = useState(false);
  const [linkComponentId, setLinkComponentId] = useState<string | null>(null);
  const [linkVulnId, setLinkVulnId] = useState("");
  const [linking, setLinking] = useState(false);

  const { data, loading, error, reload } = useAsyncData<ComponentBundle>(async () => {
    const [componentResponse, stats, vulnResponse, scans] = await Promise.all([
      api<Component[] | { data?: Component[] }>("/components"),
      apiSilent<ComponentStats>("/components/stats"),
      apiSilent<{ data?: VulnRef[] }>("/vulnerabilities", { query: { per_page: 200 } }),
      apiSilent<ScanRef[]>("/scans"),
    ]);
    return {
      components: Array.isArray(componentResponse) ? componentResponse : (componentResponse.data ?? []),
      stats,
      vulns: vulnResponse?.data ?? [],
      scans: scans ?? [],
    };
  }, []);

  const components = data?.components ?? [];
  const vulns = data?.vulns ?? [];
  const scans = data?.scans ?? [];

  const sortedComponents = useMemo(
    () =>
      [...components].sort((a, b) => {
        const hostDiff = hostsOf(b).length - hostsOf(a).length;
        if (hostDiff !== 0) return hostDiff;
        return a.name.localeCompare(b.name, "zh-CN");
      }),
    [components],
  );

  const filteredComponents = useMemo(() => {
    const keyword = query.trim().toLowerCase();
    return sortedComponents.filter((component) => {
      if (typeFilter !== "all" && component.type !== typeFilter) return false;
      if (!keyword) return true;
      return [component.name, component.vendor, component.version]
        .join(" ")
        .toLowerCase()
        .includes(keyword);
    });
  }, [sortedComponents, typeFilter, query]);

  const stats = useMemo(() => {
    const localByType: Record<string, number> = {};
    components.forEach((component) => {
      const key = component.type ?? "other";
      localByType[key] = (localByType[key] ?? 0) + 1;
    });
    const byType = data?.stats?.by_type ?? localByType;
    const hostKeys = new Set<string>();
    components.forEach((component) => {
      hostsOf(component).forEach((host) => {
        hostKeys.add(`${host.ip ?? ""}:${host.port ?? ""}`);
      });
    });
    return {
      total: data?.stats?.total ?? components.length,
      webServer: byType.web_server ?? 0,
      middleware: byType.middleware ?? 0,
      library: byType.library ?? 0,
      database: byType.database ?? 0,
      os: byType.os ?? 0,
      hostsCovered: data?.stats?.hosts_covered ?? hostKeys.size,
      withVulns:
        data?.stats?.with_vulns ??
        components.filter((component) => (component.vuln_ids ?? []).length > 0).length,
    };
  }, [components, data?.stats]);

  const detailComponent = detailId
    ? (components.find((component) => component.id === detailId) ?? null)
    : null;
  const linkComponent = linkComponentId
    ? (components.find((component) => component.id === linkComponentId) ?? null)
    : null;

  const vulnById = useMemo(() => {
    const map = new Map<string, VulnRef>();
    vulns.forEach((vuln) => map.set(vuln.id, vuln));
    return map;
  }, [vulns]);

  const openCreate = () => {
    setForm(EMPTY_FORM);
    setFormOpen(true);
  };

  const submitForm = async () => {
    const name = form.name.trim();
    if (!name) {
      toast.warning("组件名称不能为空");
      return;
    }
    setSubmitting(true);
    try {
      const result = await api<{ id?: string; duplicate?: boolean }>("/components", {
        method: "POST",
        body: {
          name,
          version: form.version.trim(),
          type: form.type,
          vendor: form.vendor.trim(),
        },
      });
      if (result?.duplicate) toast.warning("该组件已存在（自动去重）");
      else toast.success("组件已新增");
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
      await api(`/components/${encodeURIComponent(deleteTarget.id)}`, { method: "DELETE" });
      toast.success("已删除");
      setDeleteTarget(null);
      await reload(true);
    } catch (err) {
      toast.danger("删除失败", { description: errorMessage(err) });
    } finally {
      setDeleting(false);
    }
  };

  const submitExtract = async () => {
    if (!extractScanId) {
      toast.warning("请选择要提取的扫描任务");
      return;
    }
    setExtracting(true);
    try {
      const result = await api<{ created?: number; updated?: number }>("/components/extract", {
        method: "POST",
        body: { scan_id: extractScanId },
      });
      toast.success(`提取完成：新增 ${result?.created ?? 0}，更新 ${result?.updated ?? 0}`);
      setExtractOpen(false);
      setExtractScanId("");
      await reload(true);
    } catch (err) {
      toast.danger("提取失败", { description: errorMessage(err) });
    } finally {
      setExtracting(false);
    }
  };

  const submitLinkVuln = async () => {
    if (!linkComponent) return;
    if (!linkVulnId) {
      toast.warning("请选择要关联的漏洞");
      return;
    }
    setLinking(true);
    try {
      await api(`/components/${encodeURIComponent(linkComponent.id)}/vulns`, {
        method: "POST",
        body: { vuln_id: linkVulnId },
      });
      toast.success("已关联漏洞");
      setLinkOpen(false);
      setLinkVulnId("");
      await reload(true);
    } catch (err) {
      toast.danger("关联失败", { description: errorMessage(err) });
    } finally {
      setLinking(false);
    }
  };

  const linkableVulns = linkComponent
    ? vulns.filter((vuln) => !(linkComponent.vuln_ids ?? []).includes(vuln.id))
    : [];

  const columns: DataTableColumn<Component>[] = [
    {
      id: "component",
      header: "组件",
      isRowHeader: true,
      cell: (component) => (
        <IdentityCell
          description={component.vendor || typeLabel(component.type)}
          icon={<Cube />}
          name={component.name}
        />
      ),
    },
    {
      id: "version",
      header: "版本",
      cell: (component) => <span className="mono-value">{component.version || "—"}</span>,
    },
    {
      id: "type",
      header: "类型",
      cell: (component) => <TagChip>{typeLabel(component.type)}</TagChip>,
    },
    {
      id: "vendor",
      header: "厂商",
      cell: (component) => <span className="text-sm text-muted">{component.vendor || "—"}</span>,
    },
    {
      id: "hosts",
      header: "主机实例",
      cell: (component) => (
        <span className="tabular text-sm text-accent">{hostsOf(component).length}</span>
      ),
    },
    {
      id: "vulns",
      header: "关联漏洞",
      cell: (component) => {
        const count = (component.vuln_ids ?? []).length;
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
      id: "source",
      header: "来源",
      cell: (component) => (
        <TagChip tone={component.source === "scan" ? "accent" : "default"}>
          {component.source === "scan" ? "扫描提取" : "手动"}
        </TagChip>
      ),
    },
    {
      id: "actions",
      header: "操作",
      className: "w-10",
      cell: (component) => {
        const actions: OverflowAction[] = [{ id: "detail", label: "查看详情", icon: <Eye /> }];
        if (canManage) {
          actions.push(
            { id: "link", label: "关联漏洞", icon: <Link /> },
            { id: "delete", label: "删除", icon: <TrashBin />, danger: true },
          );
        }
        return (
          <OverflowMenu
            actions={actions}
            onAction={(actionId) => {
              if (actionId === "detail") setDetailId(component.id);
              if (actionId === "delete") setDeleteTarget(component);
              if (actionId === "link") {
                setLinkVulnId("");
                setLinkComponentId(component.id);
                setLinkOpen(true);
              }
            }}
          />
        );
      },
    },
  ];

  return (
    <PageContainer>
      <PageHeader
        actions={
          canManage ? (
            <>
              <Button variant="secondary" onPress={() => setExtractOpen(true)}>
                <ArrowUpFromSquare className="size-4" />
                从扫描提取
              </Button>
              <Button variant="primary" onPress={openCreate}>
                <Plus className="size-4" />
                新增组件
              </Button>
            </>
          ) : undefined
        }
        description="目标主机软件组件台账：Web 服务器 / 中间件 / 框架 / 数据库 / 库，支持扫描自动提取与漏洞关联"
        title="组件管理"
      />

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5">
        <StatCard
          hint={`Web ${stats.webServer} · 中间件 ${stats.middleware} · 库 ${stats.library}`}
          label="组件总数"
          tone="accent"
          value={stats.total}
        />
        <StatCard hint="主机:端口实例" label="主机覆盖" tone="accent" value={stats.hostsCovered} />
        <StatCard hint="存在关联 CVE" label="关联漏洞" tone="danger" value={stats.withVulns} />
        <StatCard hint="需重点关注" label="数据库组件" tone="warning" value={stats.database} />
        <StatCard hint="指纹识别" label="操作系统" value={stats.os} />
      </div>

      <Panel
        description={`共 ${filteredComponents.length} 条 · 搜索为本地筛选${canManage ? "" : " · 仅管理员可维护组件台账"}`}
        padded={false}
        title="组件台账"
      >
        <div className="flex flex-wrap items-center gap-2 border-b border-separator px-4 py-3">
          <SearchInput
            ariaLabel="搜索组件"
            className="w-full sm:w-72"
            placeholder="搜索：组件名 / 厂商 / 版本"
            value={query}
            onChange={setQuery}
          />
          <SelectControl
            label="类型筛选"
            options={[
              { id: "all", label: "全部类型" },
              ...COMPONENT_TYPE_OPTIONS,
            ]}
            value={typeFilter}
            onChange={setTypeFilter}
          />
        </div>
        <DataTable
          ariaLabel="组件台账"
          columns={columns}
          empty={{
            icon: <Cube className="size-5" />,
            title: "暂无组件",
            hint: "执行扫描后会自动从服务指纹提取组件，或由管理员点击右上角手动新增。",
            action: canManage ? (
              <Button size="sm" variant="secondary" onPress={openCreate}>
                新增组件
              </Button>
            ) : null,
          }}
          error={error}
          getRowId={(component) => component.id}
          isLoading={loading}
          onRetry={() => void reload()}
          rows={filteredComponents}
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
        title="新增组件"
      >
        <div className="flex flex-col gap-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <TextField
              isRequired
              value={form.name}
              onChange={(value) => setForm((previous) => ({ ...previous, name: value }))}
            >
              <Label>组件名称</Label>
              <Input placeholder="如 Apache httpd / Log4j / MySQL" />
            </TextField>
            <TextField
              value={form.version}
              onChange={(value) => setForm((previous) => ({ ...previous, version: value }))}
            >
              <Label>版本</Label>
              <Input placeholder="如 2.4.49" />
            </TextField>
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <SelectControl
              className="w-full"
              label="类型"
              options={COMPONENT_TYPE_OPTIONS}
              value={form.type}
              onChange={(value) => setForm((previous) => ({ ...previous, type: value }))}
            />
            <TextField
              value={form.vendor}
              onChange={(value) => setForm((previous) => ({ ...previous, vendor: value }))}
            >
              <Label>厂商</Label>
              <Input placeholder="如 Apache / Oracle" />
            </TextField>
          </div>
        </div>
      </ModalShell>

      <ModalShell
        footer={
          <>
            <Button isDisabled={extracting} variant="tertiary" onPress={() => setExtractOpen(false)}>
              取消
            </Button>
            <Button
              isDisabled={extracting || !extractScanId}
              variant="primary"
              onPress={() => void submitExtract()}
            >
              {extracting ? "提取中…" : "提取"}
            </Button>
          </>
        }
        isOpen={extractOpen}
        onOpenChange={setExtractOpen}
        title="从扫描提取组件"
        description="解析扫描结果中的服务指纹，自动创建或更新组件台账。"
      >
        {scans.length === 0 ? (
          <p className="rounded-lg border border-separator bg-default/40 px-3 py-2.5 text-sm text-muted">
            没有可提取的扫描任务
          </p>
        ) : (
          <SelectControl
            className="w-full"
            label="扫描任务"
            options={scans.map((scan) => ({
              id: scan.id,
              label: `${scan.target ?? scan.id}${scan.status ? `（${SCAN_STATUS_LABEL[scan.status] ?? scan.status}）` : ""}`,
            }))}
            value={extractScanId}
            onChange={setExtractScanId}
          />
        )}
      </ModalShell>

      <ModalShell
        footer={
          <>
            <Button variant="tertiary" onPress={() => setDetailId(null)}>
              关闭
            </Button>
            {canManage && detailComponent ? (
              <Button
                variant="primary"
                onPress={() => {
                  setLinkVulnId("");
                  setLinkComponentId(detailComponent.id);
                  setLinkOpen(true);
                }}
              >
                <Link className="size-4" />
                关联漏洞
              </Button>
            ) : null}
          </>
        }
        isOpen={Boolean(detailComponent)}
        onOpenChange={(open) => {
          if (!open) setDetailId(null);
        }}
        size="lg"
        title="组件详情"
        description={detailComponent?.name}
      >
        {detailComponent ? (
          <div className="flex flex-col gap-5">
            <div className="flex flex-wrap items-center gap-1.5">
              <TagChip tone="accent">{typeLabel(detailComponent.type)}</TagChip>
              <TagChip>{SOURCE_LABEL[detailComponent.source ?? "manual"] ?? "手动录入"}</TagChip>
            </div>

            <DetailList
              items={[
                { label: "组件名称", value: detailComponent.name },
                { label: "版本", value: detailComponent.version || "—" },
                { label: "厂商", value: detailComponent.vendor || "—" },
                { label: "类型", value: typeLabel(detailComponent.type) },
                {
                  label: "来源",
                  value: SOURCE_LABEL[detailComponent.source ?? "manual"] ?? "手动录入",
                },
                { label: "创建时间", value: fmtDateTime(detailComponent.created_at) },
                { label: "更新时间", value: fmtDateTime(detailComponent.updated_at) },
                { label: "备注", value: detailComponent.notes || "—", span: 1 },
              ]}
            />

            <div>
              <p className="mb-2 text-xs font-medium uppercase tracking-wide text-muted">
                主机实例（资产 → 组件）
              </p>
              {hostsOf(detailComponent).length === 0 ? (
                <p className="rounded-lg border border-separator bg-default/40 px-3 py-2.5 text-sm text-muted">
                  无主机实例
                </p>
              ) : (
                <ul className="divide-y divide-separator rounded-lg border border-separator">
                  {hostsOf(detailComponent).map((host, index) => (
                    <li className="flex flex-wrap items-center gap-2 px-3 py-2" key={`${host.ip}-${host.port}-${index}`}>
                      <span className="mono-value text-foreground">
                        {host.ip || "—"}
                        {host.port != null ? `:${host.port}` : ""}
                      </span>
                      {host.service ? <TagChip>{host.service}</TagChip> : null}
                      {host.scan_id ? (
                        <span className="mono-value ml-auto text-muted">{host.scan_id}</span>
                      ) : null}
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div>
              <p className="mb-2 text-xs font-medium uppercase tracking-wide text-muted">
                关联漏洞（组件 → CVE）
              </p>
              {(detailComponent.vuln_ids ?? []).length === 0 ? (
                <p className="rounded-lg border border-separator bg-default/40 px-3 py-2.5 text-sm text-muted">
                  暂无关联漏洞
                </p>
              ) : (
                <ul className="divide-y divide-separator rounded-lg border border-separator">
                  {(detailComponent.vuln_ids ?? []).map((vulnId) => {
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
          </div>
        ) : null}
      </ModalShell>

      <ModalShell
        footer={
          <>
            <Button isDisabled={linking} variant="tertiary" onPress={() => setLinkOpen(false)}>
              取消
            </Button>
            <Button
              isDisabled={linking || !linkVulnId}
              variant="primary"
              onPress={() => void submitLinkVuln()}
            >
              {linking ? "关联中…" : "关联"}
            </Button>
          </>
        }
        isOpen={linkOpen}
        onOpenChange={setLinkOpen}
        title="关联漏洞"
        description={linkComponent?.name}
      >
        {linkableVulns.length === 0 ? (
          <p className="rounded-lg border border-separator bg-default/40 px-3 py-2.5 text-sm text-muted">
            没有可关联的漏洞（请先执行扫描产生漏洞记录）
          </p>
        ) : (
          <SelectControl
            className="w-full"
            label="选择漏洞"
            options={linkableVulns.map((vuln) => ({
              id: vuln.id,
              label: `${vuln.name ?? vuln.id}${vuln.cve ? ` · ${vuln.cve}` : ""}`,
            }))}
            value={linkVulnId}
            onChange={setLinkVulnId}
          />
        )}
      </ModalShell>

      <ConfirmDialog
        confirmLabel="删除"
        description={
          deleteTarget
            ? `确认删除该组件？「${deleteTarget.name} ${deleteTarget.version ?? ""}」将从台账中移除。`
            : ""
        }
        isOpen={Boolean(deleteTarget)}
        isPending={deleting}
        onConfirm={() => void confirmDelete()}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title="删除组件"
        tone="danger"
      />
    </PageContainer>
  );
}
