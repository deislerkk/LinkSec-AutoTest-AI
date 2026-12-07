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
  AntennaSignal,
  Copy,
  PaperPlane,
  Plus,
  TriangleExclamation,
} from "@gravity-ui/icons";

import {
  ConfirmDialog,
  DataTable,
  EmptyState,
  Mono,
  ModalShell,
  PageContainer,
  PageHeader,
  Panel,
  TagChip,
} from "@/components/ui";
import { ApiError, api, errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { fmtDateTime } from "@/lib/format";
import { useAsyncData } from "@/lib/hooks";
import { useSettings } from "@/lib/settings";
import { useShellData } from "@/lib/shell-data";

interface C2Command {
  id: string;
  command: string;
  status: string;
  result?: string;
  created_at?: string;
}

interface C2Session {
  id: string;
  host?: string;
  os?: string;
  arch?: string;
  user?: string;
  pid?: number | string | null;
  ip?: string;
  alive?: boolean;
  last_seen?: string;
  registered_at?: string;
  commands?: C2Command[];
}

interface PayloadResponse {
  type: string;
  payload: string;
}

type HighRiskOutcome<T> = { kind: "ok"; data: T } | { kind: "pending"; approvalId: string };

/** 高危接口统一调用：202 审批挂起 → pending，其余非 2xx 抛错。 */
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

const PAYLOAD_TYPES = [
  { id: "python", label: "Python 反弹Shell" },
  { id: "bash", label: "Bash 反弹Shell" },
  { id: "powershell", label: "PowerShell" },
];

const COMMAND_STATUS_LABEL: Record<string, string> = {
  pending: "待执行",
  running: "执行中",
  done: "已回传",
  failed: "失败",
};

function commandStatusLabel(status?: string): string {
  if (!status) return "—";
  return COMMAND_STATUS_LABEL[status] ?? status;
}

export function C2Page() {
  const { user } = useAuth();
  const { settings } = useSettings();
  const { refresh: refreshBadges } = useShellData();
  const disabled = !settings.c2_enabled;
  const canWrite = user?.role !== "viewer";

  const { data, loading, error, reload } = useAsyncData<C2Session[]>(async () => {
    if (disabled) return [];
    return api<C2Session[]>("/c2/sessions");
  }, [disabled]);

  const sessions = useMemo(
    () =>
      [...(data ?? [])].sort((a, b) => (b.last_seen ?? "").localeCompare(a.last_seen ?? "")),
    [data],
  );
  const aliveCount = sessions.filter((session) => session.alive).length;

  // ── Payload 生成 ────────────────────────────────────────────────
  const [payloadFormOpen, setPayloadFormOpen] = useState(false);
  const [payloadType, setPayloadType] = useState("python");
  const [payloadLhost, setPayloadLhost] = useState("");
  const [payloadPort, setPayloadPort] = useState("4444");
  const [payloadConfirmOpen, setPayloadConfirmOpen] = useState(false);
  const [payloadSubmitting, setPayloadSubmitting] = useState(false);
  const [payloadResult, setPayloadResult] = useState<
    (PayloadResponse & { lhost: string; lport: string }) | null
  >(null);

  // ── C2 指令下发 ─────────────────────────────────────────────────
  const [commandSession, setCommandSession] = useState<C2Session | null>(null);
  const [command, setCommand] = useState("");
  const [commandConfirmOpen, setCommandConfirmOpen] = useState(false);
  const [commandSubmitting, setCommandSubmitting] = useState(false);
  const [commandResult, setCommandResult] = useState<C2Command | null>(null);

  const openPayloadForm = (type?: string) => {
    if (type) setPayloadType(type);
    setPayloadFormOpen(true);
  };

  const openCommandForm = (session: C2Session) => {
    setCommandSession(session);
    setCommand("");
    setCommandResult(null);
  };

  const submitPayload = async () => {
    const port = Number(payloadPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      toast.warning("监听端口需为 1–65535 的整数");
      return;
    }
    const lhost = payloadLhost.trim() || "127.0.0.1";
    setPayloadSubmitting(true);
    try {
      const outcome = await postHighRisk<PayloadResponse>("/c2/payload", {
        type: payloadType,
        lhost,
        lport: String(port),
      });
      setPayloadConfirmOpen(false);
      setPayloadFormOpen(false);
      if (outcome.kind === "pending") {
        toast.info("已提交审批", {
          description: `Payload 生成已提交审批，等待管理员处理（审批单 ${outcome.approvalId}）。`,
        });
        void refreshBadges();
        return;
      }
      setPayloadResult({ ...outcome.data, lhost, lport: String(port) });
    } catch (err) {
      toast.danger("生成 Payload 失败", { description: errorMessage(err) });
    } finally {
      setPayloadSubmitting(false);
    }
  };

  const submitCommand = async () => {
    if (!commandSession) return;
    const trimmed = command.trim();
    if (!trimmed) {
      toast.warning("请输入要下发的命令");
      return;
    }
    setCommandSubmitting(true);
    try {
      const outcome = await postHighRisk<C2Command>(
        `/c2/sessions/${encodeURIComponent(commandSession.id)}/command`,
        { command: trimmed },
      );
      setCommandConfirmOpen(false);
      if (outcome.kind === "pending") {
        setCommandSession(null);
        toast.info("已提交审批", {
          description: `指令已提交审批，等待管理员审批后下发（审批单 ${outcome.approvalId}）。`,
        });
        void refreshBadges();
        return;
      }
      setCommandResult(outcome.data);
      toast.success("指令已登记", {
        description: "状态为待执行，结果需由外部 Beacon 回传。",
      });
      void reload(true);
    } catch (err) {
      toast.danger("指令下发失败", { description: errorMessage(err) });
    } finally {
      setCommandSubmitting(false);
    }
  };

  const copyPayload = async () => {
    if (!payloadResult) return;
    try {
      await navigator.clipboard.writeText(payloadResult.payload);
      toast.success("已复制");
    } catch {
      toast.danger("复制失败", { description: "请手动选择文本复制。" });
    }
  };

  const columns = [
    {
      id: "id",
      header: "ID",
      cell: (row: C2Session) => <Mono>{row.id}</Mono>,
    },
    {
      id: "host",
      header: "主机名",
      isRowHeader: true,
      cell: (row: C2Session) => (
        <span className="text-sm font-medium text-foreground">{row.host || "—"}</span>
      ),
    },
    {
      id: "ip",
      header: "IP",
      cell: (row: C2Session) => <Mono className="text-muted">{row.ip || "—"}</Mono>,
    },
    {
      id: "os",
      header: "系统",
      cell: (row: C2Session) => {
        const os = row.os || "Linux";
        return (
          <TagChip tone={os.toLowerCase().includes("win") ? "default" : "success"}>{os}</TagChip>
        );
      },
    },
    {
      id: "user",
      header: "用户",
      cell: (row: C2Session) => <span className="text-sm text-muted">{row.user || "—"}</span>,
    },
    {
      id: "last_seen",
      header: "最后活跃",
      cell: (row: C2Session) => (
        <span className="tabular text-xs text-muted">{fmtDateTime(row.last_seen)}</span>
      ),
    },
    {
      id: "actions",
      header: "操作",
      cell: (row: C2Session) => (
        <Button
          isDisabled={!canWrite}
          size="sm"
          variant="tertiary"
          onPress={() => openCommandForm(row)}
        >
          <PaperPlane className="size-4" />
          执行命令
        </Button>
      ),
    },
  ];

  if (disabled) {
    return (
      <PageContainer>
        <PageHeader description="命令控制会话管理与 Payload 生成" title="C2 框架" />
        <Panel padded>
          <EmptyState
            hint="C2 框架默认收敛关闭，管理员可在系统设置中启用对应入口后使用。"
            icon={<AntennaSignal className="size-5" />}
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
          <Button isDisabled={!canWrite} variant="secondary" onPress={() => openPayloadForm()}>
            <Plus className="size-4" />
            生成 Payload
          </Button>
        }
        description="命令控制会话管理与 Payload 生成"
        title="C2 框架"
      />

      <div className="flex items-start gap-2 rounded-xl border border-border bg-surface px-4 py-3 text-sm text-foreground shadow-surface">
        <TriangleExclamation className="mt-0.5 size-4 shrink-0 text-warning" />
        <div className="space-y-1">
          <p>当前为会话登记与指令台账；指令执行由外部 Beacon 完成，平台不内置回连客户端。</p>
          {settings.approval_mode ? (
            <p className="text-muted">审批模式已开启：Payload 生成与命令下发需管理员审批。</p>
          ) : null}
        </div>
      </div>

      <Panel
        description={
          loading ? "正在同步会话…" : `活跃 ${aliveCount} / 共 ${sessions.length} 个会话`
        }
        padded={false}
        title={
          <span className="flex items-center gap-2">
            <span aria-hidden="true" className="size-1.5 rounded-full bg-success" />
            活跃 Beacon 会话
          </span>
        }
      >
        <DataTable
          ariaLabel="C2 Beacon 会话"
          columns={columns}
          empty={{
            icon: <AntennaSignal className="size-5" />,
            title: "暂无 Beacon 会话在线",
            hint: "会话需由外部 Beacon 调用 POST /api/c2/sessions 注册。",
          }}
          error={error}
          getRowId={(row) => row.id}
          isLoading={loading}
          onRetry={() => void reload()}
          rows={sessions}
        />
      </Panel>

      <Panel
        description="选择模板快速生成反弹 Shell 示例，仅限已授权环境使用。"
        title="Payload 模板"
      >
        <div className="grid gap-3 sm:grid-cols-3">
          {PAYLOAD_TYPES.map((item) => (
            <button
              className="flex flex-col items-start gap-1 rounded-xl border border-border bg-surface px-4 py-3 text-left transition-colors hover:border-accent/40 hover:bg-accent/5 disabled:cursor-not-allowed disabled:opacity-60"
              disabled={!canWrite}
              key={item.id}
              type="button"
              onClick={() => openPayloadForm(item.id)}
            >
              <span className="text-sm font-medium text-foreground">{item.label}</span>
              <span className="text-xs text-muted">点击生成</span>
            </button>
          ))}
        </div>
      </Panel>

      {/* Payload 表单 */}
      <ModalShell
        footer={
          <>
            <Button slot="close" variant="tertiary">
              取消
            </Button>
            <Button
              isDisabled={payloadSubmitting}
              variant="primary"
              onPress={() => setPayloadConfirmOpen(true)}
            >
              生成
            </Button>
          </>
        }
        isOpen={payloadFormOpen}
        onOpenChange={setPayloadFormOpen}
        title="生成 Beacon Payload"
      >
        <div className="flex flex-col gap-4">
          <Select
            aria-label="Payload 类型"
            selectedKey={payloadType}
            onSelectionChange={(key) => setPayloadType(String(key))}
          >
            <Label>类型</Label>
            <Select.Trigger>
              <Select.Value />
              <Select.Indicator />
            </Select.Trigger>
            <Select.Popover>
              <ListBox>
                {PAYLOAD_TYPES.map((item) => (
                  <ListBox.Item id={item.id} key={item.id} textValue={item.label}>
                    {item.label}
                    <ListBox.ItemIndicator />
                  </ListBox.Item>
                ))}
              </ListBox>
            </Select.Popover>
          </Select>
          <div className="grid gap-4 sm:grid-cols-2">
            <TextField value={payloadPort} onChange={setPayloadPort}>
              <Label>监听端口</Label>
              <Input placeholder="4444" />
            </TextField>
            <TextField value={payloadLhost} onChange={setPayloadLhost}>
              <Label>监听地址 (LHOST)</Label>
              <Input placeholder="192.168.1.100" />
            </TextField>
          </div>
          <p className="text-xs text-muted">
            Payload 为示例框架代码，仅限已授权环境使用；生成动作在审批模式开启时需管理员批准。
          </p>
        </div>
      </ModalShell>

      {/* Payload 二次确认 */}
      <ConfirmDialog
        confirmLabel="生成 Payload"
        description={
          <>
            类型：{PAYLOAD_TYPES.find((item) => item.id === payloadType)?.label ?? payloadType}
            <br />
            监听地址：{payloadLhost.trim() || "127.0.0.1"} · 端口：{payloadPort}
            <br />
            {settings.approval_mode
              ? "审批模式已开启：确认后将提交管理员审批，不立即生成。"
              : "确认后将立即生成 Payload 文本。"}
          </>
        }
        isOpen={payloadConfirmOpen}
        isPending={payloadSubmitting}
        onConfirm={() => void submitPayload()}
        onOpenChange={setPayloadConfirmOpen}
        title="确认生成 Payload？"
        tone="danger"
      />

      {/* Payload 结果 */}
      <ModalShell
        footer={
          <>
            <Button variant="primary" onPress={() => void copyPayload()}>
              <Copy className="size-4" />
              复制
            </Button>
            <Button slot="close" variant="tertiary">
              关闭
            </Button>
          </>
        }
        isOpen={payloadResult !== null}
        onOpenChange={(open) => {
          if (!open) setPayloadResult(null);
        }}
        title="Payload 已生成"
      >
        {payloadResult ? (
          <div className="flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <TagChip tone="warning">{payloadResult.type.toUpperCase()}</TagChip>
              <span className="text-xs text-muted">
                LHOST: {payloadResult.lhost} · LPORT: {payloadResult.lport}
              </span>
            </div>
            <pre className="max-h-64 overflow-auto rounded-lg bg-[#1A2540] px-4 py-3 font-mono text-xs leading-relaxed whitespace-pre-wrap break-all text-[#C8D8F0] select-all">
              {payloadResult.payload}
            </pre>
          </div>
        ) : null}
      </ModalShell>

      {/* 指令下发 */}
      <ModalShell
        description={
          commandSession
            ? `${commandSession.host || "unknown"} · ${commandSession.ip || "—"} · 会话 ${commandSession.id}`
            : undefined
        }
        footer={
          <>
            <Button slot="close" variant="tertiary">
              关闭
            </Button>
            <Button
              isDisabled={commandSubmitting}
              variant="primary"
              onPress={() => {
                if (!command.trim()) {
                  toast.warning("请输入要下发的命令");
                  return;
                }
                setCommandConfirmOpen(true);
              }}
            >
              发送
            </Button>
          </>
        }
        isOpen={commandSession !== null}
        onOpenChange={(open) => {
          if (!open) setCommandSession(null);
        }}
        title="执行命令"
      >
        <div className="flex flex-col gap-3">
          <TextField value={command} onChange={setCommand}>
            <Label>命令</Label>
            <Input
              placeholder="whoami"
              onKeyDown={(event) => {
                if (event.key === "Enter" && !event.nativeEvent.isComposing) {
                  event.preventDefault();
                  if (!command.trim()) {
                    toast.warning("请输入要下发的命令");
                    return;
                  }
                  setCommandConfirmOpen(true);
                }
              }}
            />
          </TextField>
          {commandResult ? (
            <div className="rounded-lg border border-border bg-default/50 px-3 py-2.5 text-xs text-foreground">
              <p>
                命令已发送：<Mono>{commandResult.command}</Mono>
              </p>
              <p className="mt-1 text-muted">
                状态：{commandStatusLabel(commandResult.status)} · 登记时间{" "}
                {fmtDateTime(commandResult.created_at)}
              </p>
              <p className="mt-1 text-muted">指令仅登记到会话台账，结果需由外部 Beacon 回传。</p>
            </div>
          ) : null}
          <p className="text-xs text-muted">
            指令将登记到该会话并等待外部 Beacon 拉取；审批模式开启时需管理员批准后才会下发。
          </p>
        </div>
      </ModalShell>

      <ConfirmDialog
        confirmLabel="下发指令"
        description={
          <>
            会话：{commandSession?.host || "unknown"}（{commandSession?.ip || "—"}）
            <br />
            命令：<Mono>{command.trim()}</Mono>
            <br />
            {settings.approval_mode
              ? "审批模式已开启：确认后提交管理员审批，不立即下发。"
              : "确认后将立即登记该指令。"}
          </>
        }
        isOpen={commandConfirmOpen}
        isPending={commandSubmitting}
        onConfirm={() => void submitCommand()}
        onOpenChange={setCommandConfirmOpen}
        title="确认下发指令？"
        tone="danger"
      />
    </PageContainer>
  );
}
