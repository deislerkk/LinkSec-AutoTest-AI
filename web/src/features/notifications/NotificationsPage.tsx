import { useMemo, useState } from "react";
import {
  Button,
  Input,
  Label,
  ListBox,
  Select,
  TextArea,
  TextField,
  toast,
} from "@heroui/react";
import { Bell, PaperPlane, Plus } from "@gravity-ui/icons";

import {
  DataTable,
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
import { fmtDateTime } from "@/lib/format";
import { useAsyncData } from "@/lib/hooks";

type Tone = "accent" | "default" | "success" | "warning" | "danger";

const TYPE_OPTIONS = [
  { id: "info", label: "信息" },
  { id: "warn", label: "警告" },
  { id: "error", label: "错误" },
  { id: "success", label: "成功" },
];

const TYPE_LABEL: Record<string, string> = {
  info: "信息",
  warn: "警告",
  error: "错误",
  success: "成功",
};

const TYPE_TONE: Record<string, Tone> = {
  info: "accent",
  warn: "warning",
  error: "danger",
  success: "success",
};

const CHANNEL_OPTIONS = [
  { id: "system", label: "系统内" },
  { id: "dingtalk", label: "钉钉" },
  { id: "feishu", label: "飞书" },
  { id: "wechat", label: "企微" },
];

const CHANNEL_LABEL: Record<string, string> = {
  system: "系统内",
  dingtalk: "钉钉",
  feishu: "飞书",
  wechat: "企微",
};

const STATUS_LABEL: Record<string, string> = {
  sent: "已投递",
  delivered: "已投递",
  pending: "投递中",
  failed: "投递失败",
};

function statusLabel(status?: string): string {
  if (!status) return "—";
  return STATUS_LABEL[status] ?? status;
}

function statusTone(status?: string): Tone {
  if (!status) return "default";
  if (/(失败|failed|error|校验失败)/i.test(status)) return "danger";
  if (/(已投递|sent|delivered|成功)/i.test(status)) return "success";
  return "default";
}

interface Notification {
  id: string;
  type?: string;
  title?: string;
  message?: string;
  channel?: string;
  status?: string;
  sent_at?: string;
}

interface NotifyForm {
  type: string;
  channel: string;
  title: string;
  message: string;
  webhook: string;
}

const EMPTY_FORM: NotifyForm = {
  type: "info",
  channel: "system",
  title: "",
  message: "",
  webhook: "",
};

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
      className={className ?? "w-full"}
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

export function NotificationsPage() {
  const { user } = useAuth();
  const role = user?.role ?? "viewer";
  const canWrite = role === "admin" || role === "operator";

  const [sendOpen, setSendOpen] = useState(false);
  const [form, setForm] = useState<NotifyForm>(EMPTY_FORM);
  const [submitting, setSubmitting] = useState(false);

  const { data, loading, error, reload } = useAsyncData<Notification[]>(
    () => api<Notification[]>("/notifications"),
    [],
  );

  const sortedNotifications = useMemo(
    () =>
      [...(data ?? [])].sort((a, b) =>
        (b.sent_at ?? "").localeCompare(a.sent_at ?? ""),
      ),
    [data],
  );

  const stats = useMemo(() => {
    const delivered = sortedNotifications.filter((item) => statusTone(item.status) === "success").length;
    const failed = sortedNotifications.filter((item) => statusTone(item.status) === "danger").length;
    return {
      total: sortedNotifications.length,
      delivered,
      failed,
      pending: sortedNotifications.length - delivered - failed,
    };
  }, [sortedNotifications]);

  const openSend = () => {
    setForm(EMPTY_FORM);
    setSendOpen(true);
  };

  const submitSend = async () => {
    const title = form.title.trim();
    if (!title) {
      toast.warning("标题不能为空");
      return;
    }
    setSubmitting(true);
    try {
      await api("/notifications/send", {
        method: "POST",
        body: {
          type: form.type,
          channel: form.channel,
          title,
          message: form.message,
          webhook: form.webhook.trim(),
        },
      });
      toast.success("通知已发送");
      setSendOpen(false);
      setForm(EMPTY_FORM);
      await reload(true);
    } catch (err) {
      toast.danger("发送失败", { description: errorMessage(err) });
    } finally {
      setSubmitting(false);
    }
  };

  const columns: DataTableColumn<Notification>[] = [
    {
      id: "type",
      header: "类型",
      isRowHeader: true,
      cell: (item) => (
        <TagChip tone={TYPE_TONE[item.type ?? ""] ?? "default"}>
          {TYPE_LABEL[item.type ?? ""] ?? item.type ?? "信息"}
        </TagChip>
      ),
    },
    {
      id: "title",
      header: "标题",
      cell: (item) => <span className="text-sm font-medium text-foreground">{item.title || "—"}</span>,
    },
    {
      id: "message",
      header: "消息",
      cell: (item) => (
        <span className="line-clamp-2 max-w-[360px] text-sm text-muted">{item.message || "—"}</span>
      ),
    },
    {
      id: "channel",
      header: "渠道",
      cell: (item) => (
        <span className="text-sm text-muted">
          {CHANNEL_LABEL[item.channel ?? ""] ?? item.channel ?? "—"}
        </span>
      ),
    },
    {
      id: "status",
      header: "状态",
      cell: (item) => (
        <TagChip tone={statusTone(item.status)}>{statusLabel(item.status)}</TagChip>
      ),
    },
    {
      id: "sent_at",
      header: "时间",
      cell: (item) => <span className="mono-value text-muted">{fmtDateTime(item.sent_at)}</span>,
    },
  ];

  return (
    <PageContainer>
      <PageHeader
        actions={
          canWrite ? (
            <Button variant="primary" onPress={openSend}>
              <Plus className="size-4" />
              发送通知
            </Button>
          ) : undefined
        }
        description="安全事件与机器人通知管理，支持系统内与钉钉 / 飞书 / 企微投递"
        title="通知"
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard hint="最近 50 条" label="通知记录" tone="accent" value={stats.total} />
        <StatCard hint="后端已投递" label="已投递" tone="success" value={stats.delivered} />
        <StatCard hint="投递或校验失败" label="失败" tone="danger" value={stats.failed} />
        <StatCard hint="未写入投递状态" label="仅记录" value={stats.pending} />
      </div>

      <Panel description={`共 ${sortedNotifications.length} 条 · 按时间倒序`} padded={false} title="通知记录">
        <DataTable
          ariaLabel="通知记录"
          columns={columns}
          empty={{
            icon: <Bell className="size-5" />,
            title: "暂无通知记录",
            hint: "发送一条通知后，这里会展示投递记录与状态。",
            action: canWrite ? (
              <Button size="sm" variant="secondary" onPress={openSend}>
                发送通知
              </Button>
            ) : null,
          }}
          error={error}
          getRowId={(item) => item.id}
          isLoading={loading}
          onRetry={() => void reload()}
          rows={sortedNotifications}
        />
      </Panel>

      <ModalShell
        footer={
          <>
            <Button isDisabled={submitting} variant="tertiary" onPress={() => setSendOpen(false)}>
              取消
            </Button>
            <Button isDisabled={submitting} variant="primary" onPress={() => void submitSend()}>
              <PaperPlane className="size-4" />
              {submitting ? "发送中…" : "发送"}
            </Button>
          </>
        }
        isOpen={sendOpen}
        onOpenChange={setSendOpen}
        title="发送通知"
      >
        <div className="flex flex-col gap-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <SelectControl
              className="w-full"
              label="类型"
              options={TYPE_OPTIONS}
              value={form.type}
              onChange={(value) => setForm((previous) => ({ ...previous, type: value }))}
            />
            <SelectControl
              className="w-full"
              label="渠道"
              options={CHANNEL_OPTIONS}
              value={form.channel}
              onChange={(value) => setForm((previous) => ({ ...previous, channel: value }))}
            />
          </div>
          <TextField
            isRequired
            value={form.title}
            onChange={(value) => setForm((previous) => ({ ...previous, title: value }))}
          >
            <Label>标题</Label>
            <Input placeholder="通知标题" />
          </TextField>
          <TextField
            value={form.message}
            onChange={(value) => setForm((previous) => ({ ...previous, message: value }))}
          >
            <Label>消息内容</Label>
            <TextArea className="w-full" placeholder="通知内容…" rows={4} />
          </TextField>
          {form.channel !== "system" ? (
            <TextField
              value={form.webhook}
              onChange={(value) => setForm((previous) => ({ ...previous, webhook: value }))}
            >
              <Label>Webhook URL（钉钉 / 飞书 / 企微）</Label>
              <Input placeholder="https://oapi.dingtalk.com/robot/send?access_token=..." />
            </TextField>
          ) : null}
          <p className="text-xs text-muted">
            系统内渠道只写入通知记录；外部渠道需填写 Webhook，后端默认拒绝私网 / 回环地址，失败原因会写入状态列。
          </p>
        </div>
      </ModalShell>
    </PageContainer>
  );
}
