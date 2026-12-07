import { useMemo, useState } from "react";
import { Button, toast } from "@heroui/react";
import {
  ArrowRotateLeft,
  CircleCheck,
  CircleXmark,
  Copy,
  MagicWand,
  TriangleExclamation,
  Wrench,
} from "@gravity-ui/icons";

import {
  DataTable,
  ErrorState,
  IdentityCell,
  LoadingBlock,
  ModalShell,
  PageContainer,
  PageHeader,
  Panel,
  StatCard,
  TagChip,
  type DataTableColumn,
} from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { useAsyncData } from "@/lib/hooks";

interface ToolStatusItem {
  name: string;
  title?: string;
  desc?: string;
  available?: boolean;
  version?: string;
  path?: string;
}

interface ToolsStatus {
  tools?: ToolStatusItem[];
  missing?: string[];
  total?: number;
  available?: number;
}

interface RepairItem {
  name?: string;
  message?: string;
  reason?: string;
}

interface RepairResult {
  repaired?: RepairItem[];
  failed?: RepairItem[];
  total?: number;
  summary?: string;
}

interface ManualCommand {
  tool: string;
  command: string;
}

export function ToolsPage() {
  const { user } = useAuth();
  const role = user?.role ?? "viewer";
  const canManage = role === "admin";

  const [installingTool, setInstallingTool] = useState<string | null>(null);
  const [repairing, setRepairing] = useState(false);
  const [repairResult, setRepairResult] = useState<RepairResult | null>(null);
  const [manualCommand, setManualCommand] = useState<ManualCommand | null>(null);

  const { data, loading, error, reload } = useAsyncData<ToolsStatus>(
    () => api<ToolsStatus>("/tools/status"),
    [],
  );

  const tools = useMemo(() => {
    const list = data?.tools ?? [];
    return [...list].sort((a, b) => {
      const availableDiff = Number(a.available ?? false) - Number(b.available ?? false);
      if (availableDiff !== 0) return availableDiff;
      return (a.title ?? a.name).localeCompare(b.title ?? b.name, "zh-CN");
    });
  }, [data?.tools]);

  const missing = useMemo(
    () => data?.missing ?? tools.filter((tool) => !tool.available).map((tool) => tool.name),
    [data?.missing, tools],
  );

  const total = data?.total ?? tools.length;
  const available = data?.available ?? tools.filter((tool) => tool.available).length;
  const health = total > 0 ? Math.round((available / total) * 100) : 0;

  const installTool = async (tool: string) => {
    setInstallingTool(tool);
    try {
      const result = await api<{ ok?: boolean; message?: string; install_cmd?: string }>(
        "/tools/install",
        { method: "POST", body: { tool } },
      );
      if (result?.ok) {
        toast.success(`${tool} 已安装`);
      } else {
        toast.warning("安装未完成", {
          description: result?.message || "服务器未返回安装结果，请查看手动安装命令。",
        });
        if (result?.install_cmd) setManualCommand({ tool, command: result.install_cmd });
      }
      await reload(true);
    } catch (err) {
      toast.danger("安装请求失败", { description: errorMessage(err) });
    } finally {
      setInstallingTool(null);
    }
  };

  const repairAll = async () => {
    setRepairing(true);
    try {
      const result = await api<RepairResult>("/tools/repair-all", { method: "POST" });
      setRepairResult(result ?? {});
      await reload(true);
    } catch (err) {
      toast.danger("自动修复请求失败", { description: errorMessage(err) });
    } finally {
      setRepairing(false);
    }
  };

  const copyCommand = async (command: string) => {
    try {
      await navigator.clipboard.writeText(command);
      toast.success("命令已复制");
    } catch {
      toast.danger("复制失败", { description: "当前浏览器不允许写入剪贴板，请手动选择命令复制。" });
    }
  };

  const columns: DataTableColumn<ToolStatusItem>[] = [
    {
      id: "tool",
      header: "工具",
      isRowHeader: true,
      cell: (tool) => (
        <IdentityCell description={tool.name} icon={<Wrench />} name={tool.title ?? tool.name} />
      ),
    },
    {
      id: "desc",
      header: "用途",
      cell: (tool) => <span className="text-sm text-muted">{tool.desc || "—"}</span>,
    },
    {
      id: "status",
      header: "状态",
      cell: (tool) => (
        <TagChip tone={tool.available ? "success" : "danger"}>
          {tool.available ? "可用" : "缺失"}
        </TagChip>
      ),
    },
    {
      id: "version",
      header: "版本",
      cell: (tool) => (
        <span className="mono-value block max-w-[260px] truncate text-muted" title={tool.version}>
          {tool.version || "—"}
        </span>
      ),
    },
    {
      id: "actions",
      header: "修复 / 下载",
      className: "w-32",
      cell: (tool) => {
        if (tool.available) return <span className="text-sm text-muted">—</span>;
        if (!canManage) return <span className="text-sm text-muted">仅管理员</span>;
        return (
          <Button
            isDisabled={installingTool !== null}
            size="sm"
            variant="secondary"
            onPress={() => void installTool(tool.name)}
          >
            {installingTool === tool.name ? "安装中…" : "修复 / 下载"}
          </Button>
        );
      },
    },
  ];

  const repaired = repairResult?.repaired ?? [];
  const failed = repairResult?.failed ?? [];

  return (
    <PageContainer>
      <PageHeader
        actions={
          <>
            <Button isDisabled={loading} variant="secondary" onPress={() => void reload()}>
              <ArrowRotateLeft className="size-4" />
              立即巡检
            </Button>
            {canManage ? (
              <Button
                isDisabled={repairing || missing.length === 0}
                variant="primary"
                onPress={() => void repairAll()}
              >
                <MagicWand className="size-4" />
                {repairing ? "正在修复…" : "自动修复全部缺失"}
              </Button>
            ) : null}
          </>
        }
        description="渗透测试工具链健康检查 · 缺失工具一键修复 / 下载"
        title="工具巡检"
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard hint="纳入巡检" label="工具总数" tone="accent" value={total} />
        <StatCard hint="已就绪" label="可用" tone="success" value={available} />
        <StatCard hint="需修复 / 下载" label="缺失" tone="danger" value={missing.length} />
        <StatCard hint="可用占比" label="健康度" tone="warning" value={`${health}%`} />
      </div>

      <Panel
        description={`Kali 工具链 · 共 ${tools.length} 项${canManage ? "" : " · 仅管理员可安装 / 修复工具"}`}
        padded={false}
        title="工具清单"
      >
        {loading && tools.length === 0 ? (
          <LoadingBlock label="正在检测工具链…" />
        ) : error ? (
          <ErrorState message={error} onRetry={() => void reload()} />
        ) : (
          <DataTable
            ariaLabel="工具巡检清单"
            columns={columns}
            empty={{
              icon: <Wrench className="size-5" />,
              title: "暂无工具巡检数据",
              hint: "点击右上角「立即巡检」重新检测宿主机工具链。",
            }}
            getRowId={(tool) => tool.name}
            rows={tools}
          />
        )}
      </Panel>

      <ModalShell
        footer={
          <>
            <Button variant="tertiary" onPress={() => setManualCommand(null)}>
              关闭
            </Button>
            {manualCommand ? (
              <Button variant="primary" onPress={() => void copyCommand(manualCommand.command)}>
                <Copy className="size-4" />
                复制命令
              </Button>
            ) : null}
          </>
        }
        isOpen={manualCommand !== null}
        onOpenChange={(open) => {
          if (!open) setManualCommand(null);
        }}
        title={`手动安装 ${manualCommand?.tool ?? ""}`}
        description="服务器未能自动安装（通常需要 root 权限），请在服务器上执行："
      >
        <pre className="mono-value max-h-60 overflow-auto whitespace-pre-wrap rounded-lg border border-separator bg-default/50 px-3 py-2.5 text-foreground">
          {manualCommand?.command}
        </pre>
      </ModalShell>

      <ModalShell
        footer={
          <>
            <Button variant="tertiary" onPress={() => setRepairResult(null)}>
              关闭
            </Button>
            <Button
              variant="primary"
              onPress={() => {
                setRepairResult(null);
                void reload();
              }}
            >
              <ArrowRotateLeft className="size-4" />
              重新巡检
            </Button>
          </>
        }
        isOpen={repairResult !== null}
        onOpenChange={(open) => {
          if (!open) setRepairResult(null);
        }}
        size="lg"
        title="自动修复结果"
        description={
          repairResult?.summary
            ? `${repairResult.summary}；失败项请以 root 执行对应安装命令后重新巡检`
            : "失败项请以 root 执行对应安装命令后重新巡检"
        }
      >
        {repaired.length === 0 && failed.length === 0 ? (
          <p className="rounded-lg border border-separator bg-default/40 px-3 py-2.5 text-sm text-muted">
            无缺失工具
          </p>
        ) : (
          <ul className="divide-y divide-separator rounded-lg border border-separator">
            {repaired.map((item, index) => (
              <li className="flex items-start gap-2 px-3 py-2.5" key={`repaired-${item.name ?? index}`}>
                <TagChip tone="success">已修复</TagChip>
                <div className="min-w-0">
                  <p className="mono-value text-foreground">{item.name ?? "—"}</p>
                  <p className="mt-0.5 break-words text-xs text-muted">{item.message ?? "—"}</p>
                </div>
              </li>
            ))}
            {failed.map((item, index) => (
              <li className="flex items-start gap-2 px-3 py-2.5" key={`failed-${item.name ?? index}`}>
                <TagChip tone="danger">失败</TagChip>
                <div className="min-w-0">
                  <p className="mono-value text-foreground">{item.name ?? "—"}</p>
                  <p className="mt-0.5 break-words text-xs text-muted">{item.reason ?? "—"}</p>
                </div>
              </li>
            ))}
          </ul>
        )}
      </ModalShell>

      {!canManage && missing.length > 0 ? (
        <div className="flex items-start gap-2 rounded-xl border border-separator bg-surface px-4 py-3 text-sm text-muted shadow-surface">
          <TriangleExclamation className="mt-0.5 size-4 shrink-0 text-warning" />
          <p>
            当前角色无工具安装权限（后端仅管理员可执行安装 / 修复）。缺失工具清单可查看，修复需联系管理员，
            或由管理员在服务器上手工安装。
          </p>
        </div>
      ) : null}

      {canManage && repaired.length === 0 && failed.length === 0 && missing.length > 0 ? (
        <div className="flex items-start gap-2 rounded-xl border border-separator bg-surface px-4 py-3 text-sm text-muted shadow-surface">
          <CircleCheck className="mt-0.5 size-4 shrink-0 text-success" />
          <p>
            自动修复会调用后端批量安装接口；Go 后端在非 root 部署下通常返回失败结果，
            请按「手动安装」命令在服务器上执行。
          </p>
        </div>
      ) : null}

      {missing.length > 0 ? (
        <p className="text-xs text-muted">
          <CircleXmark className="mr-1 inline size-3.5 align-[-2px]" />
          缺失工具可能导致扫描阶段被跳过，建议在执行正式任务前完成修复。
        </p>
      ) : null}
    </PageContainer>
  );
}
