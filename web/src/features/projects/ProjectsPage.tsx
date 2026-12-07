import { useMemo, useState } from "react";
import {
  Button,
  Card,
  Input,
  Label,
  TextArea,
  TextField,
  toast,
} from "@heroui/react";
import {
  Calendar,
  FileText,
  FolderOpen,
  Pencil,
  Plus,
  Target,
  TrashBin,
} from "@gravity-ui/icons";

import {
  ConfirmDialog,
  DetailList,
  EmptyState,
  Mono,
  ModalShell,
  OverflowMenu,
  PageContainer,
  PageHeader,
  Panel,
  StatCard,
  StatusChip,
} from "@/components/ui";
import { API_BASE, api, errorMessage, getToken } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { fmtDate } from "@/lib/format";
import { useAsyncData } from "@/lib/hooks";
import { useShellData } from "@/lib/shell-data";

interface Project {
  id: string;
  name: string;
  description?: string;
  scope?: string[];
  status?: string;
  scan_ids?: string[];
  vuln_ids?: string[];
  facts?: Record<string, unknown>;
  created_at?: string;
  updated_at?: string;
}

interface ScanRef {
  id: string;
  target: string;
  status: string;
  finished_at?: string;
  started_at?: string;
}

interface ReportBlock {
  kind?: string;
  text?: string;
}

interface ProjectsBundle {
  projects: Project[];
  scans: ScanRef[];
}

const REPORT_FORMATS: { id: string; label: string }[] = [
  { id: "docx", label: "Word" },
  { id: "pdf", label: "PDF" },
  { id: "md", label: "Markdown" },
  { id: "html", label: "HTML" },
];

export function ProjectsPage() {
  const { user } = useAuth();
  const { refresh: refreshShell } = useShellData();
  const canWrite = user?.role === "admin" || user?.role === "operator";

  const { data, loading, error, reload } = useAsyncData<ProjectsBundle>(async () => {
    const [projects, scans] = await Promise.all([
      api<Project[]>("/projects"),
      api<ScanRef[]>("/scans"),
    ]);
    return {
      projects: [...projects].sort((a, b) =>
        (b.created_at ?? "").localeCompare(a.created_at ?? ""),
      ),
      scans,
    };
  }, []);

  const [createOpen, setCreateOpen] = useState(false);
  const [editing, setEditing] = useState<Project | null>(null);
  const [detail, setDetail] = useState<Project | null>(null);
  const [deleting, setDeleting] = useState<Project | null>(null);
  const [reporting, setReporting] = useState<Project | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [formName, setFormName] = useState("");
  const [formDescription, setFormDescription] = useState("");
  const [formScope, setFormScope] = useState("");

  const [reportScanId, setReportScanId] = useState<string | null>(null);
  const [reportLoading, setReportLoading] = useState(false);
  const [reportError, setReportError] = useState<string | null>(null);
  const [reportBlocks, setReportBlocks] = useState<ReportBlock[]>([]);

  const projects = data?.projects ?? [];
  const scans = data?.scans ?? [];

  const stats = useMemo(
    () => ({
      total: projects.length,
      active: projects.filter((item) => (item.status ?? "active") === "active").length,
      scopes: projects.reduce((sum, item) => sum + (item.scope?.length ?? 0), 0),
      vulns: projects.reduce((sum, item) => sum + (item.vuln_ids?.length ?? 0), 0),
    }),
    [projects],
  );

  const openCreate = () => {
    setFormName("");
    setFormDescription("");
    setFormScope("");
    setCreateOpen(true);
  };

  const openEdit = (project: Project) => {
    setFormName(project.name);
    setFormDescription(project.description ?? "");
    setEditing(project);
  };

  const afterMutation = async () => {
    await reload(true);
    void refreshShell();
  };

  const handleCreate = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!formName.trim()) {
      toast.warning("项目名称不能为空");
      return;
    }
    setSubmitting(true);
    try {
      await api("/projects", {
        method: "POST",
        body: {
          name: formName.trim(),
          description: formDescription,
          scope: formScope
            .split("\n")
            .map((line) => line.trim())
            .filter(Boolean),
        },
      });
      toast.success("项目已创建");
      setCreateOpen(false);
      await afterMutation();
    } catch (err) {
      toast.danger("创建失败", { description: errorMessage(err) });
    } finally {
      setSubmitting(false);
    }
  };

  const handleUpdate = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!editing) return;
    if (!formName.trim()) {
      toast.warning("项目名称不能为空");
      return;
    }
    setSubmitting(true);
    try {
      await api(`/projects/${editing.id}`, {
        method: "PUT",
        body: { name: formName.trim(), description: formDescription },
      });
      toast.success("项目已更新");
      setEditing(null);
      await afterMutation();
    } catch (err) {
      toast.danger("更新失败", { description: errorMessage(err) });
    } finally {
      setSubmitting(false);
    }
  };

  const handleDelete = async () => {
    if (!deleting) return;
    setSubmitting(true);
    try {
      await api(`/projects/${deleting.id}`, { method: "DELETE" });
      toast.success("项目已删除");
      setDeleting(null);
      await afterMutation();
    } catch (err) {
      toast.danger("删除失败", { description: errorMessage(err) });
    } finally {
      setSubmitting(false);
    }
  };

  const resolveReportScan = (project: Project): string | null => {
    const lastScan = (project.scan_ids ?? []).slice(-1)[0];
    if (lastScan) return lastScan;
    const completed = scans.find((scan) => scan.status === "completed");
    return completed?.id ?? null;
  };

  const openReport = async (project: Project) => {
    const scanId = resolveReportScan(project);
    if (!scanId) {
      toast.warning("暂无可用扫描任务生成报告");
      return;
    }
    setReporting(project);
    setReportScanId(scanId);
    setReportBlocks([]);
    setReportError(null);
    setReportLoading(true);
    try {
      const preview = await api<{ blocks?: ReportBlock[] }>(`/ai/report/${scanId}/preview`);
      setReportBlocks(preview.blocks ?? []);
    } catch (err) {
      setReportError(errorMessage(err));
    } finally {
      setReportLoading(false);
    }
  };

  const downloadReport = (format: string) => {
    if (!reportScanId) return;
    const url = `${API_BASE}/ai/report/${reportScanId}/export?format=${format}&token=${encodeURIComponent(
      getToken(),
    )}`;
    window.open(url, "_blank");
    toast.info(`已发起 ${REPORT_FORMATS.find((item) => item.id === format)?.label ?? format} 下载`);
  };

  const renderBlock = (block: ReportBlock, index: number) => {
    const text = block.text ?? "";
    switch (block.kind) {
      case "h1":
        return (
          <h2 className="mt-4 text-base font-semibold text-foreground" key={index}>
            {text}
          </h2>
        );
      case "h2":
        return (
          <h3 className="mt-3 text-sm font-semibold text-foreground" key={index}>
            {text}
          </h3>
        );
      case "h3":
        return (
          <h4 className="mt-2 text-sm font-medium text-foreground" key={index}>
            {text}
          </h4>
        );
      case "bullet":
        return (
          <p className="flex gap-2 text-sm text-foreground" key={index}>
            <span aria-hidden="true" className="text-muted">
              ·
            </span>
            {text}
          </p>
        );
      case "hr":
        return <hr className="my-3 border-separator" key={index} />;
      default:
        return (
          <p className="text-sm leading-relaxed text-foreground" key={index}>
            {text}
          </p>
        );
    }
  };

  return (
    <PageContainer>
      <PageHeader
        actions={
          canWrite ? (
            <Button variant="primary" onPress={openCreate}>
              <Plus className="size-4" />
              新建项目
            </Button>
          ) : null
        }
        description="渗透测试项目全生命周期管理：范围、扫描与报告"
        title="项目管理"
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard hint="全部项目空间" label="项目总数" value={stats.total} icon={<FolderOpen />} />
        <StatCard hint="状态为 active" label="进行中" tone="accent" value={stats.active} />
        <StatCard hint="登记的目标条目" label="目标范围" value={stats.scopes} icon={<Target />} />
        <StatCard hint="已关联漏洞" label="关联漏洞" tone="danger" value={stats.vulns} />
      </div>

      <Panel
        actions={
          <Button variant="secondary" onPress={() => void reload()}>
            刷新
          </Button>
        }
        description="卡片列出项目范围、漏洞关联与报告入口"
        padded
        title="项目列表"
      >
        {error ? (
          <EmptyState
            action={
              <Button size="sm" variant="secondary" onPress={() => void reload()}>
                重试
              </Button>
            }
            hint={error}
            title="项目加载失败"
          />
        ) : loading ? (
          <p className="py-10 text-center text-sm text-muted">正在加载项目…</p>
        ) : projects.length === 0 ? (
          <EmptyState
            action={
              canWrite ? (
                <Button size="sm" variant="primary" onPress={openCreate}>
                  <Plus className="size-4" />
                  新建项目
                </Button>
              ) : null
            }
            hint="项目把目标范围、扫描任务与报告组织在一起。"
            icon={<FolderOpen className="size-5" />}
            title="暂无项目，创建第一个渗透测试项目"
          />
        ) : (
          <div className="grid gap-4 lg:grid-cols-2 2xl:grid-cols-3">
            {projects.map((project) => (
              <Card
                className="gap-0 rounded-xl border border-separator p-0 shadow-surface transition-colors hover:border-border-secondary"
                key={project.id}
              >
                <Card.Content className="flex flex-col gap-3 p-4">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <p className="truncate text-sm font-medium text-foreground">{project.name}</p>
                      <p className="mt-0.5 line-clamp-2 text-xs leading-relaxed text-muted">
                        {project.description || "暂无描述"}
                      </p>
                    </div>
                    <StatusChip
                      label={project.status === "active" ? "进行中" : "已完成"}
                      status={project.status === "active" ? "active" : "completed"}
                    />
                  </div>

                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted">
                    <span className="flex items-center gap-1">
                      <Target className="size-3.5" />
                      {(project.scope ?? []).length} 个目标范围
                    </span>
                    <span className="flex items-center gap-1">
                      <FileText className="size-3.5" />
                      {(project.vuln_ids ?? []).length} 个漏洞
                    </span>
                    <span className="flex items-center gap-1">
                      <Calendar className="size-3.5" />
                      {fmtDate(project.created_at)}
                    </span>
                  </div>

                  <div className="flex items-center justify-between gap-2 border-t border-separator pt-2.5">
                    <div className="flex items-center gap-1">
                      <Button size="sm" variant="secondary" onPress={() => setDetail(project)}>
                        详情
                      </Button>
                      <Button size="sm" variant="tertiary" onPress={() => void openReport(project)}>
                        报告
                      </Button>
                    </div>
                    {canWrite ? (
                      <OverflowMenu
                        actions={[
                          { id: "edit", label: "编辑", icon: <Pencil /> },
                          { id: "delete", label: "删除", icon: <TrashBin />, danger: true },
                        ]}
                        onAction={(id) => {
                          if (id === "edit") openEdit(project);
                          if (id === "delete") setDeleting(project);
                        }}
                      />
                    ) : null}
                  </div>
                </Card.Content>
              </Card>
            ))}
          </div>
        )}
      </Panel>

      <ModalShell
        description="登记项目背景与授权范围，后续扫描与报告都归属该项目。"
        isOpen={createOpen}
        onOpenChange={setCreateOpen}
        title="新建项目"
      >
        <form className="flex flex-col gap-3.5" onSubmit={handleCreate}>
          <TextField isRequired value={formName} onChange={setFormName}>
            <Label>项目名称</Label>
            <Input placeholder="如：某公司2025年渗透测试" />
          </TextField>
          <TextField value={formDescription} onChange={setFormDescription}>
            <Label>描述</Label>
            <TextArea placeholder="项目背景、目标说明…" rows={3} />
          </TextField>
          <TextField value={formScope} onChange={setFormScope}>
            <Label>目标范围（每行一个）</Label>
            <TextArea placeholder={"192.168.1.0/24\nhttps://target.com"} rows={4} />
          </TextField>
          <div className="mt-1 flex justify-end gap-2">
            <Button type="button" variant="tertiary" onPress={() => setCreateOpen(false)}>
              取消
            </Button>
            <Button isDisabled={submitting} type="submit" variant="primary">
              {submitting ? "创建中…" : "创建项目"}
            </Button>
          </div>
        </form>
      </ModalShell>

      <ModalShell
        description="仅修改名称与描述，目标范围在项目详情中查看。"
        isOpen={Boolean(editing)}
        onOpenChange={(open) => !open && setEditing(null)}
        title="编辑项目"
      >
        <form className="flex flex-col gap-3.5" onSubmit={handleUpdate}>
          <TextField isRequired value={formName} onChange={setFormName}>
            <Label>项目名称</Label>
            <Input />
          </TextField>
          <TextField value={formDescription} onChange={setFormDescription}>
            <Label>描述</Label>
            <TextArea rows={4} />
          </TextField>
          <div className="mt-1 flex justify-end gap-2">
            <Button type="button" variant="tertiary" onPress={() => setEditing(null)}>
              取消
            </Button>
            <Button isDisabled={submitting} type="submit" variant="primary">
              {submitting ? "保存中…" : "保存"}
            </Button>
          </div>
        </form>
      </ModalShell>

      <ModalShell
        isOpen={Boolean(detail)}
        onOpenChange={(open) => !open && setDetail(null)}
        size="lg"
        title={`项目详情 — ${detail?.name ?? ""}`}
      >
        {detail ? (
          <div className="flex flex-col gap-4">
            <DetailList
              items={[
                {
                  label: "状态",
                  value: (
                    <StatusChip
                      label={detail.status === "active" ? "进行中" : "已完成"}
                      status={detail.status === "active" ? "active" : "completed"}
                    />
                  ),
                },
                { label: "创建时间", value: fmtDate(detail.created_at) },
                { label: "项目 ID", value: <Mono>{detail.id}</Mono> },
              ]}
            />
            <div>
              <p className="text-xs font-medium text-muted">描述</p>
              <p className="mt-1 text-sm text-foreground">{detail.description || "暂无描述"}</p>
            </div>
            <div>
              <p className="text-xs font-medium text-muted">目标范围</p>
              <div className="mt-1 rounded-lg border border-separator bg-default/40 px-3 py-2">
                {(detail.scope ?? []).length === 0 ? (
                  <p className="text-sm text-muted">未设置</p>
                ) : (
                  <ul className="flex flex-col gap-1">
                    {(detail.scope ?? []).map((item) => (
                      <li key={item}>
                        <Mono>{item}</Mono>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
            <div>
              <p className="text-xs font-medium text-muted">项目黑板（Facts）</p>
              <pre className="mt-1 max-h-32 overflow-auto rounded-lg border border-separator bg-default/40 px-3 py-2 font-mono text-xs leading-relaxed text-muted">
                {JSON.stringify(detail.facts ?? {}, null, 2)}
              </pre>
            </div>
            <div className="flex justify-end gap-2">
              <Button variant="tertiary" onPress={() => setDetail(null)}>
                关闭
              </Button>
            </div>
          </div>
        ) : null}
      </ModalShell>

      <ModalShell
        description="AI 生成报告预览；导出格式以服务端实际支持为准。"
        isOpen={Boolean(reporting)}
        onOpenChange={(open) => !open && setReporting(null)}
        size="lg"
        title={`报告 — ${reporting?.name ?? ""}`}
      >
        <div className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-xs text-muted">下载：</span>
              {REPORT_FORMATS.map((format) => (
                <Button key={format.id} size="sm" variant="secondary" onPress={() => downloadReport(format.id)}>
                  {format.label}
                </Button>
              ))}
            </div>
            <Mono className="text-xs text-muted">扫描 {reportScanId ?? "—"}</Mono>
          </div>

          <div className="max-h-[46vh] overflow-y-auto rounded-lg border border-separator bg-default/30 p-4">
            {reportLoading ? (
              <p className="py-8 text-center text-sm text-muted">正在生成预览…</p>
            ) : reportError ? (
              <p className="py-8 text-center text-sm text-danger">预览加载失败：{reportError}</p>
            ) : reportBlocks.length === 0 ? (
              <p className="py-8 text-center text-sm text-muted">暂无预览内容</p>
            ) : (
              <article className="flex flex-col gap-1.5">{reportBlocks.map(renderBlock)}</article>
            )}
          </div>

          <div className="flex justify-end">
            <Button variant="tertiary" onPress={() => setReporting(null)}>
              关闭
            </Button>
          </div>
        </div>
      </ModalShell>

      <ConfirmDialog
        confirmLabel="删除项目"
        description={
          <>
            将永久删除项目 <span className="font-medium text-foreground">{deleting?.name}</span>
            ，此操作不可撤销。
          </>
        }
        isOpen={Boolean(deleting)}
        isPending={submitting}
        onConfirm={() => void handleDelete()}
        onOpenChange={(open) => !open && setDeleting(null)}
        title="确认删除此项目？"
        tone="danger"
      />
    </PageContainer>
  );
}
