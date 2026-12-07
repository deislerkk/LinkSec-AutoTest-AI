import { useMemo, useState } from "react";
import {
  Button,
  Card,
  Input,
  Label,
  ListBox,
  Select,
  TextField,
  toast,
} from "@heroui/react";
import { LogoTelegram, PaperPlane, Plus, TrashBin } from "@gravity-ui/icons";

import {
  ConfirmDialog,
  EmptyState,
  ErrorState,
  LoadingBlock,
  ModalShell,
  PageContainer,
  PageHeader,
  Panel,
  TagChip,
} from "@/components/ui";
import { api, apiSilent, errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { fmtDate, truncate } from "@/lib/format";
import { useAsyncData } from "@/lib/hooks";

interface BotType {
  id: string;
  name: string;
}

interface BotChannel {
  id: string;
  name?: string;
  type?: string;
  webhook?: string;
  token?: string;
  chat_id?: string;
  config?: { webhook?: string; token?: string; chat_id?: string };
  enabled?: boolean;
  created_at?: string;
}

interface BotSendResult {
  ok?: boolean;
  http_status?: number;
  response?: string;
}

const FALLBACK_TYPES: BotType[] = [
  { id: "dingtalk", name: "钉钉" },
  { id: "feishu", name: "飞书" },
  { id: "wechat", name: "企业微信" },
  { id: "slack", name: "Slack" },
  { id: "telegram", name: "Telegram" },
  { id: "webhook", name: "通用 Webhook" },
];

/** 通道配置对外只展示掩码，避免回显完整密钥。 */
function maskSecret(value?: string): string {
  if (!value) return "";
  const text = String(value);
  if (text.length <= 10) return "******";
  return `${text.slice(0, 6)}******${text.slice(-4)}`;
}

function channelConfigSummary(channel: BotChannel): string {
  const webhook = channel.webhook || channel.config?.webhook;
  const token = channel.token || channel.config?.token;
  const raw = webhook || token;
  return raw ? maskSecret(raw) : "未配置";
}

export function BotsPage() {
  const { user } = useAuth();
  const canWrite = user?.role !== "viewer";

  const { data, loading, error, reload } = useAsyncData<{
    types: BotType[];
    channels: BotChannel[];
  }>(async () => {
    const [types, channels] = await Promise.all([
      apiSilent<BotType[]>("/bots/types"),
      api<BotChannel[]>("/bots/channels"),
    ]);
    return { types: types && types.length > 0 ? types : FALLBACK_TYPES, channels };
  }, []);

  const types = data?.types ?? FALLBACK_TYPES;
  const typeName = useMemo(() => {
    const map = new Map<string, string>();
    for (const item of types) map.set(item.id, item.name);
    return map;
  }, [types]);

  const channels = useMemo(
    () =>
      [...(data?.channels ?? [])].sort((a, b) =>
        (b.created_at ?? "").localeCompare(a.created_at ?? ""),
      ),
    [data],
  );
  const enabledChannels = channels.filter((channel) => channel.enabled);

  // ── 群发通知 ───────────────────────────────────────────────────
  const [notifyTitle, setNotifyTitle] = useState("扫描任务完成");
  const [notifyMessage, setNotifyMessage] = useState(
    "全面渗透 192.168.10.0/24 已完成，发现 6 个漏洞",
  );
  const [sending, setSending] = useState(false);

  // ── 新增通道 ───────────────────────────────────────────────────
  const [formOpen, setFormOpen] = useState(false);
  const [formName, setFormName] = useState("");
  const [formType, setFormType] = useState("dingtalk");
  const [formWebhook, setFormWebhook] = useState("");
  const [formToken, setFormToken] = useState("");
  const [formChatId, setFormChatId] = useState("");
  const [submitting, setSubmitting] = useState(false);

  // ── 行操作 ─────────────────────────────────────────────────────
  const [busyId, setBusyId] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<BotChannel | null>(null);
  const [deleteSubmitting, setDeleteSubmitting] = useState(false);

  const openForm = () => {
    setFormName("");
    setFormType("dingtalk");
    setFormWebhook("");
    setFormToken("");
    setFormChatId("");
    setFormOpen(true);
  };

  const submitChannel = async () => {
    const webhook = formWebhook.trim();
    if (formType !== "telegram" && !webhook) {
      toast.warning("请填写 Webhook 地址");
      return;
    }
    if (formType === "telegram" && (!formToken.trim() || !formChatId.trim())) {
      toast.warning("Telegram 通道需填写 Bot Token 与 chat_id");
      return;
    }
    setSubmitting(true);
    try {
      await api("/bots/channels", {
        method: "POST",
        body: {
          name: formName.trim() || formType,
          type: formType,
          webhook,
          ...(formType === "telegram"
            ? { token: formToken.trim(), chat_id: formChatId.trim() }
            : {}),
        },
      });
      toast.success("通道已创建", {
        description: "可点击「测试」验证通道连通性。",
      });
      setFormOpen(false);
      void reload(true);
    } catch (err) {
      toast.danger("创建失败", { description: errorMessage(err) });
    } finally {
      setSubmitting(false);
    }
  };

  const testChannel = async (channel: BotChannel) => {
    setBusyId(channel.id);
    try {
      const result = await api<BotSendResult>(
        `/bots/channels/${encodeURIComponent(channel.id)}/test`,
        { method: "POST", body: { title: "LinkSec 测试通知", message: "通道连接测试" } },
      );
      if (result?.ok) {
        toast.success(`通道测试成功（HTTP ${result.http_status ?? "—"}）`);
      } else {
        toast.danger(`通道测试失败（HTTP ${result?.http_status ?? "—"}）`, {
          description: truncate(result?.response, 120) || "请检查 Webhook 配置。",
        });
      }
    } catch (err) {
      toast.danger("通道测试失败", { description: errorMessage(err) });
    } finally {
      setBusyId(null);
    }
  };

  const toggleChannel = async (channel: BotChannel) => {
    setBusyId(channel.id);
    try {
      await api(`/bots/channels/${encodeURIComponent(channel.id)}`, {
        method: "PUT",
        body: { enabled: !channel.enabled },
      });
      toast.success(channel.enabled ? "已禁用通道" : "已启用通道");
      void reload(true);
    } catch (err) {
      toast.danger("操作失败", { description: errorMessage(err) });
    } finally {
      setBusyId(null);
    }
  };

  const submitDelete = async () => {
    if (!deleteTarget) return;
    setDeleteSubmitting(true);
    try {
      await api(`/bots/channels/${encodeURIComponent(deleteTarget.id)}`, { method: "DELETE" });
      toast.success("已删除");
      setDeleteTarget(null);
      void reload(true);
    } catch (err) {
      toast.danger("删除失败", { description: errorMessage(err) });
    } finally {
      setDeleteSubmitting(false);
    }
  };

  const sendToAll = async () => {
    const title = notifyTitle.trim();
    const message = notifyMessage.trim();
    if (!title || !message) {
      toast.warning("请填写通知标题与内容");
      return;
    }
    const targets = enabledChannels;
    if (targets.length === 0) {
      toast.warning("暂无启用的通道", { description: "请先新增并启用机器人通道。" });
      return;
    }
    setSending(true);
    const results = await Promise.allSettled(
      targets.map((channel) =>
        api<BotSendResult>("/bots/send", {
          method: "POST",
          body: { title, message, channel_id: channel.id },
        }),
      ),
    );
    setSending(false);
    const success = results.filter(
      (item) => item.status === "fulfilled" && item.value?.ok,
    ).length;
    if (success > 0) {
      toast.success(`已向 ${success}/${targets.length} 个通道发送`);
    } else {
      toast.danger(`发送失败（0/${targets.length}）`, {
        description: "请检查通道 Webhook 或使用「测试」排查。",
      });
    }
  };

  const typeOptions = types;

  if (loading && !data) {
    return (
      <PageContainer>
        <PageHeader description="企业 IM 机器人与通知渠道" title="机器人接入" />
        <Panel padded>
          <LoadingBlock label="正在加载机器人通道…" />
        </Panel>
      </PageContainer>
    );
  }

  if (error && !data) {
    return (
      <PageContainer>
        <PageHeader description="企业 IM 机器人与通知渠道" title="机器人接入" />
        <Panel padded>
          <ErrorState message={error} onRetry={() => void reload()} />
        </Panel>
      </PageContainer>
    );
  }

  return (
    <PageContainer>
      <PageHeader
        actions={
          canWrite ? (
            <Button variant="primary" onPress={openForm}>
              <Plus className="size-4" />
              新增通道
            </Button>
          ) : undefined
        }
        description="企业微信 / 钉钉 / 飞书 / Slack / Telegram / 通用 Webhook"
        title="机器人接入"
      />

      <Panel
        description="群发会逐个通道调用发送接口，只发送到已启用的通道。"
        title="群发通知"
      >
        <div className="flex flex-col gap-3 lg:flex-row lg:items-end">
          <TextField className="lg:w-56" value={notifyTitle} onChange={setNotifyTitle}>
            <Label>通知标题</Label>
            <Input />
          </TextField>
          <TextField className="flex-1" value={notifyMessage} onChange={setNotifyMessage}>
            <Label>通知内容</Label>
            <Input />
          </TextField>
          <Button
            isDisabled={!canWrite || sending || enabledChannels.length === 0}
            variant="primary"
            onPress={() => void sendToAll()}
          >
            <PaperPlane className="size-4" />
            {sending ? "发送中…" : "发送到全部通道"}
          </Button>
        </div>
        <p className="mt-2 text-xs text-muted">
          {enabledChannels.length > 0
            ? `当前启用 ${enabledChannels.length} 个通道。`
            : "暂无启用的通道，请先新增通道或启用已有通道。"}
        </p>
      </Panel>

      <Panel
        description={`共 ${channels.length} 个通道 · 启用 ${enabledChannels.length} 个`}
        padded
        title="通道列表"
      >
        {channels.length === 0 ? (
          <EmptyState
            action={
              canWrite ? (
                <Button size="sm" variant="secondary" onPress={openForm}>
                  新增通道
                </Button>
              ) : undefined
            }
            hint="支持钉钉 / 飞书 / 企业微信 / Slack / Telegram / 通用 Webhook，当前后端仅对 Webhook 通道执行测试与发送。"
            icon={<LogoTelegram className="size-5" />}
            title="暂无机器人通道"
          />
        ) : (
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
            {channels.map((channel) => (
              <Card
                className="gap-0 rounded-xl border border-separator p-0 shadow-surface"
                key={channel.id}
              >
                <Card.Content className="space-y-2.5 p-4">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <p className="truncate text-sm font-medium text-foreground">
                        {channel.name || channel.id}
                      </p>
                      <p className="mt-0.5 text-xs text-muted">
                        {typeName.get(channel.type ?? "") ?? channel.type ?? "—"}
                        {channel.created_at ? ` · ${fmtDate(channel.created_at)}` : ""}
                      </p>
                    </div>
                    <TagChip tone={channel.enabled ? "success" : "default"}>
                      {channel.enabled ? "已启用" : "已禁用"}
                    </TagChip>
                  </div>
                  <p className="mono-value truncate text-xs text-muted" title="配置已掩码">
                    {channelConfigSummary(channel)}
                  </p>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Button
                      isDisabled={!canWrite || busyId === channel.id}
                      size="sm"
                      variant="tertiary"
                      onPress={() => void testChannel(channel)}
                    >
                      测试
                    </Button>
                    <Button
                      isDisabled={!canWrite || busyId === channel.id}
                      size="sm"
                      variant="tertiary"
                      onPress={() => void toggleChannel(channel)}
                    >
                      {channel.enabled ? "禁用" : "启用"}
                    </Button>
                    <Button
                      isDisabled={!canWrite}
                      size="sm"
                      variant="danger-soft"
                      onPress={() => setDeleteTarget(channel)}
                    >
                      <TrashBin className="size-4" />
                      删除
                    </Button>
                  </div>
                </Card.Content>
              </Card>
            ))}
          </div>
        )}
        <p className="mt-3 text-xs text-muted">
          安全说明：通道 Webhook / Bot Token 属敏感凭证，列表仅展示掩码；当前后端只支持 Webhook 通道的测试与发送，Telegram 暂无平台专用实现。
        </p>
      </Panel>

      {/* 新增通道 */}
      <ModalShell
        description="配置将保存到平台；请确认 Webhook 指向可信地址。"
        footer={
          <>
            <Button slot="close" variant="tertiary">
              取消
            </Button>
            <Button isDisabled={submitting} variant="primary" onPress={() => void submitChannel()}>
              保存
            </Button>
          </>
        }
        isOpen={formOpen}
        onOpenChange={setFormOpen}
        title="新增机器人通道"
      >
        <div className="flex flex-col gap-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <TextField value={formName} onChange={setFormName}>
              <Label>通道名称</Label>
              <Input placeholder="如 安全告警群" />
            </TextField>
            <Select
              aria-label="平台类型"
              selectedKey={formType}
              onSelectionChange={(key) => setFormType(String(key))}
            >
              <Label>平台类型</Label>
              <Select.Trigger>
                <Select.Value />
                <Select.Indicator />
              </Select.Trigger>
              <Select.Popover>
                <ListBox>
                  {typeOptions.map((item) => (
                    <ListBox.Item id={item.id} key={item.id} textValue={item.name}>
                      {item.name}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                  ))}
                </ListBox>
              </Select.Popover>
            </Select>
          </div>
          <TextField value={formWebhook} onChange={setFormWebhook}>
            <Label>Webhook 地址</Label>
            <Input placeholder="https://…" />
          </TextField>
          {formType === "telegram" ? (
            <div className="grid gap-4 sm:grid-cols-2">
              <TextField value={formToken} onChange={setFormToken}>
                <Label>Telegram Bot Token</Label>
                <Input placeholder="123456:ABC…" type="password" />
              </TextField>
              <TextField value={formChatId} onChange={setFormChatId}>
                <Label>Telegram chat_id</Label>
                <Input placeholder="-100123456" />
              </TextField>
            </div>
          ) : null}
          <p className="text-xs text-muted">
            当前后端仅支持 Webhook 通道的测试与发送；Telegram 通道填写 token/chat_id 后仍需可用的 webhook 才能测试。
          </p>
        </div>
      </ModalShell>

      <ConfirmDialog
        confirmLabel="删除通道"
        description={
          deleteTarget ? (
            <>
              将移除通道「{deleteTarget.name || deleteTarget.id}」，之后该通道不再接收通知。该操作不可恢复。
            </>
          ) : (
            "—"
          )
        }
        isOpen={deleteTarget !== null}
        isPending={deleteSubmitting}
        onConfirm={() => void submitDelete()}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title="删除机器人通道？"
        tone="danger"
      />
    </PageContainer>
  );
}
