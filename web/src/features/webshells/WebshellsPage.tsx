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
import { Code, PaperPlane, Plus, TrashBin } from "@gravity-ui/icons";

import {
  ConfirmDialog,
  DataTable,
  EmptyState,
  Mono,
  ModalShell,
  PageContainer,
  PageHeader,
  Panel,
  OverflowMenu,
  TagChip,
} from "@/components/ui";
import { ApiError, api, errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { fmtDateTime, truncate } from "@/lib/format";
import { useAsyncData } from "@/lib/hooks";
import { useSettings } from "@/lib/settings";
import { useShellData } from "@/lib/shell-data";

interface Webshell {
  id: string;
  url: string;
  type?: string;
  status?: string;
  created_at?: string;
}

interface ExecResult {
  command: string;
  output?: string;
  result?: string;
}

type HighRiskOutcome<T> = { kind: "ok"; data: T } | { kind: "pending"; approvalId: string };

async function postHighRisk<T>(path: string, body: unknown): Promise<HighRiskOutcome<T>> {
  try {
    const data = await api<T | { approval_id?: string; status?: string }>(path, {
      method: "POST",
      body,
    });
    const maybe = data as { approval_id?: string; status?: string } | null;
    if (maybe && typeof maybe === "object" && maybe.approval_id && maybe.status === "pending") {
      return { kind: "pending", approvalId: maybe.approval_id };
    }
    return { kind: "ok", data: data as T };
  } catch (err) {
    if (err instanceof ApiError && err.status === 202) {
      const payload = err.payload as { approval_id?: string } | null;
      return { kind: "pending", approvalId: payload?.approval_id ?? "—" };
    }
    throw err;
  }
}

const TYPE_OPTIONS = [
  { id: "php", label: "PHP" },
  { id: "aspx", label: "ASPX" },
  { id: "jsp", label: "JSP" },
];

const OS_OPTIONS = ["Linux", "Windows"];
const ENCODING_OPTIONS = ["base64", "raw"];

function isConnected(status?: string): boolean {
  return status === "active" || status === "connected";
}

export function WebshellsPage() {
  const { user } = useAuth();
  const { settings } = useSettings();
  const { refresh: refreshBadges } = useShellData();
  const disabled = !settings.webshell_enabled;
  const canWrite = user?.role !== "viewer";

  const { data, loading, error, reload } = useAsyncData<Webshell[]>(async () => {
    if (disabled) return [];
    return api<Webshell[]>("/webshells");
  }, [disabled]);

  const rows = useMemo(
    () => [...(data ?? [])].sort((a, b) => (b.created_at ?? "").localeCompare(a.created_at ?? "")),
    [data],
  );

  // ── 新增 WebShell ───────────────────────────────────────────────
  const [addOpen, setAddOpen] = useState(false);
  const [addUrl, setAddUrl] = useState("");
  const [addType, setAddType] = useState("php");
  const [addPassword, setAddPassword] = useState("");
  const [addOs, setAddOs] = useState("Linux");
  const [addEncoding, setAddEncoding] = useState("base64");
  const [addNote, setAddNote] = useState("");
  const [addSubmitting, setAddSubmitting] = useState(false);

  // ── 执行命令 ────────────────────────────────────────────────────
  const [execTarget, setExecTarget] = useState<Webshell | null>(null);
  const [execCommand, setExecCommand] = useState("");
  const [execConfirmOpen, setExecConfirmOpen] = useState(false);
  const [execSubmitting, setExecSubmitting] = useState(false);
  const [execOutput, setExecOutput] = useState<string | null>(null);

  // ── 删除 ────────────────────────────────────────────────────────
  const [deleteTarget, setDeleteTarget] = useState<Webshell | null>(null);
  const [deleteSubmitting, setDeleteSubmitting] = useState(false);

  const openAddForm = () => {
    setAddUrl("");
    setAddType("php");
    setAddPassword("");
    setAddOs("Linux");
    setAddEncoding("base64");
    setAddNote("");
    setAddOpen(true);
  };

  const submitAdd = async () => {
    const url = addUrl.trim();
    if (!url) {
      toast.warning("URL不能为空");
      return;
    }
    setAddSubmitting(true);
    try {
      await api("/webshells", {
        method: "POST",
        body: {
          url,
          type: addType,
          password: addPassword,
          os: addOs,
          encoding: addEncoding,
          note: addNote.trim(),
        },
      });
      toast.success("WebShell已添加");
      setAddOpen(false);
      void reload(true);
      void refreshBadges();
    } catch (err) {
      toast.danger("添加失败", { description: errorMessage(err) });
    } finally {
      setAddSubmitting(false);
    }
  };

  const openExecForm = (row: Webshell) => {
    setExecTarget(row);
    setExecCommand("");
    setExecOutput(null);
  };

  const submitExec = async () => {
    if (!execTarget) return;
    const command = execCommand.trim();
    if (!command) {
      toast.warning("请输入要执行的命令");
      return;
    }
    setExecSubmitting(true);
    try {
      const outcome = await postHighRisk<ExecResult>(
        `/webshells/${encodeURIComponent(execTarget.id)}/exec`,
        { command },
      );
      setExecConfirmOpen(false);
      if (outcome.kind === "pending") {
        setExecTarget(null);
        toast.info("已提交审批", {
          description: `执行请求已提交审批，批准后系统将直接执行（审批单 ${outcome.approvalId}）。`,
        });
        void refreshBadges();
        return;
      }
      const result = outcome.data;
      setExecOutput(`$ ${result.command}\n${result.output ?? result.result ?? "(无输出)"}`);
      toast.success("执行请求已登记");
      void reload(true);
    } catch (err) {
      setExecOutput(`执行失败：${errorMessage(err)}`);
      toast.danger("执行失败", { description: errorMessage(err) });
    } finally {
      setExecSubmitting(false);
    }
  };

  const submitDelete = async () => {
    if (!deleteTarget) return;
    setDeleteSubmitting(true);
    try {
      await api(`/webshells/${encodeURIComponent(deleteTarget.id)}`, { method: "DELETE" });
      toast.success("已删除");
      setDeleteTarget(null);
      void reload(true);
      void refreshBadges();
    } catch (err) {
      toast.danger("删除失败", { description: errorMessage(err) });
    } finally {
      setDeleteSubmitting(false);
    }
  };

  const columns = [
    {
      id: "url",
      header: "URL",
      isRowHeader: true,
      cell: (row: Webshell) => (
        <span className="block max-w-[320px] truncate" title={row.url}>
          <Mono>{row.url || "—"}</Mono>
        </span>
      ),
    },
    {
      id: "type",
      header: "类型",
      cell: (row: Webshell) => (
        <TagChip tone="warning">{(row.type || "—").toUpperCase()}</TagChip>
      ),
    },
    {
      id: "status",
      header: "状态",
      cell: (row: Webshell) =>
        isConnected(row.status) ? (
          <TagChip tone="success">已连接</TagChip>
        ) : (
          <TagChip tone="default">离线</TagChip>
        ),
    },
    {
      id: "created_at",
      header: "创建时间",
      cell: (row: Webshell) => (
        <span className="tabular text-xs text-muted">{fmtDateTime(row.created_at)}</span>
      ),
    },
    {
      id: "actions",
      header: "操作",
      cell: (row: Webshell) => (
        <div className="flex items-center gap-1.5">
          <Button
            isDisabled={!canWrite}
            size="sm"
            variant="tertiary"
            onPress={() => openExecForm(row)}
          >
            <PaperPlane className="size-4" />
            执行
          </Button>
          <OverflowMenu
            actions={[
              {
                id: "delete",
                label: "删除",
                icon: <TrashBin className="size-4" />,
                danger: true,
                isDisabled: !canWrite,
              },
            ]}
            ariaLabel="WebShell 更多操作"
            onAction={(id) => {
              if (id === "delete") setDeleteTarget(row);
            }}
          />
        </div>
      ),
    },
  ];

  if (disabled) {
    return (
      <PageContainer>
        <PageHeader description="Web 后门记录与命令执行" title="WebShell 管理" />
        <Panel padded>
          <EmptyState
            hint="WebShell 默认收敛关闭，管理员可在系统设置中启用对应入口后使用。"
            icon={<Code className="size-5" />}
            title="功能已收敛"
          />
        </Panel>
      </PageContainer>
    );
  }

  return (
    <PageContainer>
      <PageHeader
        actions={
          <Button isDisabled={!canWrite} variant="primary" onPress={openAddForm}>
            <Plus className="size-4" />
            添加 WebShell
          </Button>
        }
        description="Web 后门记录与命令执行"
        title="WebShell 管理"
      />

      <div className="flex items-start gap-2 rounded-xl border border-border bg-surface px-4 py-3 text-sm text-foreground shadow-surface">
        <Code className="mt-0.5 size-4 shrink-0 text-warning" />
        <div className="space-y-1">
          <p>执行结果为演示输出：后端仅登记命令，真实执行需目标 WebShell 侧配合，平台不直连目标。</p>
          {settings.approval_mode ? (
            <p className="text-muted">审批模式已开启：执行操作需管理员审批后由系统直接执行。</p>
          ) : null}
        </div>
      </div>

      <Panel
        description={loading ? "正在同步记录…" : `共 ${rows.length} 条记录`}
        padded={false}
        title="WebShell 记录"
      >
        <DataTable
          ariaLabel="WebShell 记录"
          columns={columns}
          empty={{
            icon: <Code className="size-5" />,
            title: "暂无 WebShell 记录",
            hint: "可使用「添加 WebShell」登记记录。",
            action: canWrite ? (
              <Button size="sm" variant="secondary" onPress={openAddForm}>
                添加 WebShell
              </Button>
            ) : undefined,
          }}
          error={error}
          getRowId={(row) => row.id}
          isLoading={loading}
          onRetry={() => void reload()}
          rows={rows}
        />
      </Panel>

      {/* 添加 WebShell */}
      <ModalShell
        footer={
          <>
            <Button slot="close" variant="tertiary">
              取消
            </Button>
            <Button
              isDisabled={addSubmitting}
              variant="primary"
              onPress={() => void submitAdd()}
            >
              添加
            </Button>
          </>
        }
        isOpen={addOpen}
        onOpenChange={setAddOpen}
        title="添加 WebShell"
      >
        <div className="flex flex-col gap-4">
          <TextField value={addUrl} onChange={setAddUrl}>
            <Label>WebShell URL</Label>
            <Input placeholder="http://target.com/shell.php" />
          </TextField>
          <div className="grid gap-4 sm:grid-cols-2">
            <Select
              aria-label="WebShell 类型"
              selectedKey={addType}
              onSelectionChange={(key) => setAddType(String(key))}
            >
              <Label>类型</Label>
              <Select.Trigger>
                <Select.Value />
                <Select.Indicator />
              </Select.Trigger>
              <Select.Popover>
                <ListBox>
                  {TYPE_OPTIONS.map((item) => (
                    <ListBox.Item id={item.id} key={item.id} textValue={item.label}>
                      {item.label}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                  ))}
                </ListBox>
              </Select.Popover>
            </Select>
            <TextField value={addPassword} onChange={setAddPassword}>
              <Label>密码</Label>
              <Input placeholder="pass" type="password" />
            </TextField>
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <Select
              aria-label="目标系统"
              selectedKey={addOs}
              onSelectionChange={(key) => setAddOs(String(key))}
            >
              <Label>系统</Label>
              <Select.Trigger>
                <Select.Value />
                <Select.Indicator />
              </Select.Trigger>
              <Select.Popover>
                <ListBox>
                  {OS_OPTIONS.map((item) => (
                    <ListBox.Item id={item} key={item} textValue={item}>
                      {item}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                  ))}
                </ListBox>
              </Select.Popover>
            </Select>
            <Select
              aria-label="编码方式"
              selectedKey={addEncoding}
              onSelectionChange={(key) => setAddEncoding(String(key))}
            >
              <Label>编码</Label>
              <Select.Trigger>
                <Select.Value />
                <Select.Indicator />
              </Select.Trigger>
              <Select.Popover>
                <ListBox>
                  {ENCODING_OPTIONS.map((item) => (
                    <ListBox.Item id={item} key={item} textValue={item}>
                      {item}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                  ))}
                </ListBox>
              </Select.Popover>
            </Select>
          </div>
          <TextField value={addNote} onChange={setAddNote}>
            <Label>备注</Label>
            <Input placeholder="可选备注" />
          </TextField>
          <p className="text-xs text-muted">当前后端仅持久化 URL 与类型，系统 / 编码 / 备注等字段暂不落库。</p>
        </div>
      </ModalShell>

      {/* 执行命令 */}
      <ModalShell
        description={
          execTarget
            ? `目标：${truncate(execTarget.url, 60)} · ${isConnected(execTarget.status) ? "已连接" : "离线"}`
            : undefined
        }
        footer={
          <>
            <Button slot="close" variant="tertiary">
              关闭
            </Button>
            <Button
              isDisabled={execSubmitting}
              variant="primary"
              onPress={() => {
                if (!execCommand.trim()) {
                  toast.warning("请输入要执行的命令");
                  return;
                }
                setExecConfirmOpen(true);
              }}
            >
              执行
            </Button>
          </>
        }
        isOpen={execTarget !== null}
        onOpenChange={(open) => {
          if (!open) setExecTarget(null);
        }}
        title="执行命令"
      >
        <div className="flex flex-col gap-3">
          <TextField value={execCommand} onChange={setExecCommand}>
            <Label>命令</Label>
            <Input
              placeholder="输入命令…"
              onKeyDown={(event) => {
                if (event.key === "Enter" && !event.nativeEvent.isComposing) {
                  event.preventDefault();
                  if (!execCommand.trim()) {
                    toast.warning("请输入要执行的命令");
                    return;
                  }
                  setExecConfirmOpen(true);
                }
              }}
            />
          </TextField>
          <div className="min-h-24 rounded-lg bg-[#1A2540] px-4 py-3 font-mono text-xs leading-relaxed whitespace-pre-wrap break-all text-[#C8D8F0]">
            {execSubmitting
              ? "执行中…"
              : execOutput ?? "等待输入命令…（执行结果为演示输出）"}
          </div>
          <p className="text-xs text-muted">
            该命令将由目标 WebShell 侧执行并回传结果，仅限授权范围；审批模式开启时需管理员批准。
          </p>
        </div>
      </ModalShell>

      <ConfirmDialog
        confirmLabel="执行命令"
        description={
          <>
            目标：{truncate(execTarget?.url, 80)}
            <br />
            命令：<Mono>{execCommand.trim()}</Mono>
            <br />
            {settings.approval_mode
              ? "审批模式已开启：确认后提交管理员审批，不立即执行。"
              : "确认后将立即登记执行请求（演示输出）。"}
          </>
        }
        isOpen={execConfirmOpen}
        isPending={execSubmitting}
        onConfirm={() => void submitExec()}
        onOpenChange={setExecConfirmOpen}
        title="确认执行该命令？"
        tone="danger"
      />

      <ConfirmDialog
        confirmLabel="删除记录"
        description={
          <>
            将从平台移除 <Mono>{truncate(deleteTarget?.url, 80)}</Mono>。该操作不可恢复，已产生的审计与审批记录不受影响。
          </>
        }
        isOpen={deleteTarget !== null}
        isPending={deleteSubmitting}
        onConfirm={() => void submitDelete()}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title="删除 WebShell 记录？"
        tone="danger"
      />
    </PageContainer>
  );
}
