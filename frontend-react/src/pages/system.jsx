// 系统页面组：通知 / 机器人 / 审批 / 用户与角色 / 系统设置。
import {useCallback, useEffect, useState} from "react";
import {Button, Card, Chip, Input, Label, Modal, Select, ListBox, Switch, TextField} from "@heroui/react";
import PageHeader from "../components/PageHeader";
import FormField from "../components/FormField";
import ConfirmDestructive from "../components/ConfirmDestructive";
import {IconPlus, IconBell} from "../components/icons";
import {BACKEND_NOTE, VERSION} from "../version";
import {del, get, post, put} from "../api";

/* ── 通知 ──────────────────────────────────────────────────── */
export function Notifications({notify}) {
  const [items, setItems] = useState([]);
  const load = useCallback(async () => {
    try {
      setItems(await get("/api/notifications"));
    } catch (e) {
      notify(e.message, "danger");
    }
  }, [notify]);
  useEffect(() => {
    load();
  }, [load]);
  return (
    <div className="flex flex-col gap-6">
      <PageHeader title="通知" subtitle="安全事件与任务提醒（可联动机器人通道推送）" />
      <div className="flex flex-col gap-3">
        {items.map((n) => (
          <Card key={n.id} className="flex items-center gap-3 p-4">
            <IconBell className="size-5 text-accent" aria-hidden="true" />
            <div className="flex flex-col">
              <p className="text-sm font-semibold text-foreground">{n.title}</p>
              <p className="text-xs text-muted-foreground">{n.message}</p>
            </div>
            <span className="flex-1" />
            <Chip color="neutral" size="sm" variant="flat">{n.channel}</Chip>
            <span className="text-xs text-muted-foreground">{n.sent_at}</span>
          </Card>
        ))}
      </div>
    </div>
  );
}

/* ── 机器人接入 ──────────────────────────────────────────────────── */
export function Bots({notify}) {
  const [items, setItems] = useState([]);
  const [types, setTypes] = useState([]);
  const load = useCallback(async () => {
    try {
      setItems(await get("/api/bots/channels"));
      setTypes(await get("/api/bots/types"));
    } catch (e) {
      notify(e.message, "danger");
    }
  }, [notify]);
  useEffect(() => {
    load();
  }, [load]);

  const create = async (d) => {
    try {
      await post("/api/bots/channels", d);
      notify("机器人通道已创建", "success");
      load();
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  const test = async (id) => {
    try {
      const d = await post(`/api/bots/channels/${id}/test`, {});
      notify(d?.ok ? "通道测试通过" : `通道测试失败：${d?.http_status}`, d?.ok ? "success" : "danger");
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  const remove = async (id) => {
    try {
      await del(`/api/bots/channels/${id}`);
      notify("机器人通道已删除", "success");
      load();
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="机器人接入"
        subtitle="钉钉 / 飞书 / 企业微信 / Slack / Telegram / 通用 Webhook"
        actions={<BotForm types={types} onCreate={create} />}
      />
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {items.map((b) => (
          <Card key={b.id} className="flex flex-col gap-2 p-4">
            <div className="flex items-center justify-between">
              <p className="text-base font-semibold text-foreground">{b.name}</p>
              <Chip color={b.enabled ? "success" : "warning"} size="sm" variant="flat">{b.enabled ? "启用" : "禁用"}</Chip>
            </div>
            <p className="text-xs text-muted-foreground">{b.type} · {b.webhook}</p>
            <div className="flex gap-3">
              <Button size="sm" variant="secondary" onPress={() => test(b.id)}>测试通道</Button>
              <ConfirmDestructive
                title="删除机器人通道？"
                description={`将永久删除通道「${b.name}」。`}
                actionLabel="删除通道"
                onConfirm={() => remove(b.id)}
                trigger={<Button size="sm" variant="danger-soft">删除通道</Button>}
              />
            </div>
          </Card>
        ))}
      </div>
    </div>
  );
}

function BotForm({types, onCreate}) {
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [type, setType] = useState("webhook");
  const [webhook, setWebhook] = useState("");
  return (
    <>
      <Button startContent={<IconPlus className="size-4" />} onPress={() => setOpen(true)}>新建通道</Button>
      <Modal isOpen={open} onOpenChange={setOpen}>
        <Modal.Backdrop><Modal.Container><Modal.Dialog>
          <Modal.CloseTrigger />
          <Modal.Header><Modal.Heading>新建机器人通道</Modal.Heading></Modal.Header>
          <Modal.Body className="flex flex-col gap-4">
            <FormField label="通道名称" isRequired><Input value={name} onChange={setName} placeholder="如 安全告警群" /></FormField>
            <Select className="w-full" selectedKey={type} onSelectionChange={setType} label="通道类型">
              <Select.Trigger><Select.Value /><Select.Indicator /></Select.Trigger>
              <Select.Popover>
                <ListBox aria-label="通道类型">
                  {(types || [{id: "webhook", name: "通用 Webhook"}]).map((t) => (
                    <ListBox.Item key={t.id} id={t.id} textValue={t.name}>{t.name}</ListBox.Item>
                  ))}
                </ListBox>
              </Select.Popover>
            </Select>
            <FormField label="Webhook 地址" isRequired><Input value={webhook} onChange={setWebhook} placeholder="https://…" /></FormField>
          </Modal.Body>
          <Modal.Footer>
            <Button variant="secondary" onPress={() => setOpen(false)}>取消创建</Button>
            <Button onPress={() => { onCreate({name, type, webhook}); setOpen(false); }}>保存通道</Button>
          </Modal.Footer>
        </Modal.Dialog></Modal.Container></Modal.Backdrop>
      </Modal>
    </>
  );
}

/* ── 审批中心 ──────────────────────────────────────────────────── */
export function Approvals({notify}) {
  const [items, setItems] = useState([]);
  const load = useCallback(async () => {
    try {
      setItems(await get("/api/approvals"));
    } catch (e) {
      notify(e.message, "danger");
    }
  }, [notify]);
  useEffect(() => {
    load();
  }, [load]);

  const decide = async (id, ok) => {
    try {
      await post(`/api/approvals/${id}/${ok ? "approve" : "deny"}`, {});
      notify(ok ? "审批已通过" : "审批已驳回", "success");
      load();
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <PageHeader title="审批中心" subtitle="高危操作人机协同审批（决策留痕）" />
      <div className="flex flex-col gap-3">
        {items.map((a) => (
          <Card key={a.id} className="flex items-center gap-3 p-4">
            <div className="flex flex-col">
              <p className="text-sm font-semibold text-foreground">{a.display}</p>
              <p className="text-xs text-muted-foreground">{a.path} · 申请人 {a.requester}</p>
            </div>
            <span className="flex-1" />
            <Chip color={a.status === "pending" ? "warning" : a.status === "approved" ? "success" : "danger"} size="sm" variant="flat">
              {a.status}
            </Chip>
            {a.status === "pending" ? (
              <div className="flex gap-3">
                <Button size="sm" onPress={() => decide(a.id, true)}>通过审批</Button>
                <Button size="sm" variant="danger-soft" onPress={() => decide(a.id, false)}>驳回审批</Button>
              </div>
            ) : null}
          </Card>
        ))}
      </div>
    </div>
  );
}

/* ── 用户与角色 ──────────────────────────────────────────────────── */
export function Users({notify}) {
  const [users, setUsers] = useState([]);
  const [roles, setRoles] = useState([]);
  const load = useCallback(async () => {
    try {
      setUsers(await get("/api/users"));
      setRoles(await get("/api/roles"));
    } catch (e) {
      notify(e.message, "danger");
    }
  }, [notify]);
  useEffect(() => {
    load();
  }, [load]);

  const create = async (d) => {
    try {
      await post("/api/users", d);
      notify("用户已创建", "success");
      load();
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  const remove = async (username) => {
    try {
      await del(`/api/users/${username}`);
      notify("用户已删除", "success");
      load();
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <PageHeader title="用户与角色" subtitle="平台 RBAC — 多用户 · 角色权限 · 登录保护" actions={<UserForm roles={roles} onCreate={create} />} />
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card className="overflow-x-auto p-4">
          <p className="mb-3 text-base font-semibold text-foreground">用户列表</p>
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-border text-left text-muted-foreground">
                <th className="p-2">用户名</th>
                <th className="p-2">姓名</th>
                <th className="p-2">角色</th>
                <th className="p-2">状态</th>
                <th className="p-2">操作</th>
              </tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.username} className="border-b border-border">
                  <td className="p-2 text-foreground">{u.username}</td>
                  <td className="p-2 text-foreground">{u.name}</td>
                  <td className="p-2"><Chip color="accent" size="sm" variant="flat">{u.role}</Chip></td>
                  <td className="p-2"><Chip color={u.status === "active" ? "success" : "danger"} size="sm" variant="flat">{u.status}</Chip></td>
                  <td className="p-2">
                    {u.username !== "admin" ? (
                      <ConfirmDestructive
                        title="删除用户？"
                        description={`将永久删除用户「${u.username}」。`}
                        actionLabel="删除用户"
                        onConfirm={() => remove(u.username)}
                        trigger={<Button size="sm" variant="danger-soft">删除用户</Button>}
                      />
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
        <Card className="flex flex-col gap-3 p-4">
          <p className="text-base font-semibold text-foreground">角色权限</p>
          {roles.map((r) => (
            <div key={r.id} className="rounded-md border border-border p-3">
              <div className="flex items-center gap-2">
                <Chip color={r.id === "admin" ? "danger" : r.id === "operator" ? "warning" : "success"} size="sm" variant="flat">
                  {r.name}
                </Chip>
                <span className="text-xs text-muted-foreground">{r.id}{r.builtin ? " · 内置" : ""}</span>
              </div>
              <p className="mt-2 text-xs text-muted-foreground">
                {(r.perms || []).includes("*") ? "全部权限 *" : (r.perms || []).join("、") || "只读（无写权限）"}
              </p>
            </div>
          ))}
        </Card>
      </div>
    </div>
  );
}

function UserForm({roles, onCreate}) {
  const [open, setOpen] = useState(false);
  const [username, setUsername] = useState("");
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("operator");
  return (
    <>
      <Button startContent={<IconPlus className="size-4" />} onPress={() => setOpen(true)}>新建用户</Button>
      <Modal isOpen={open} onOpenChange={setOpen}>
        <Modal.Backdrop><Modal.Container><Modal.Dialog>
          <Modal.CloseTrigger />
          <Modal.Header><Modal.Heading>新建用户</Modal.Heading></Modal.Header>
          <Modal.Body className="flex flex-col gap-4">
            <FormField label="用户名" isRequired><Input value={username} onChange={setUsername} placeholder="如 zhang.san" /></FormField>
            <FormField label="姓名"><Input value={name} onChange={setName} placeholder="张三" /></FormField>
            <FormField label="初始密码" isRequired><Input type="password" value={password} onChange={setPassword} placeholder="至少 6 位" /></FormField>
            <Select className="w-full" selectedKey={role} onSelectionChange={setRole} label="角色">
              <Select.Trigger><Select.Value /><Select.Indicator /></Select.Trigger>
              <Select.Popover>
                <ListBox aria-label="角色">
                  {roles.map((r) => (
                    <ListBox.Item key={r.id} id={r.id} textValue={r.name}>{r.name}（{r.id}）</ListBox.Item>
                  ))}
                </ListBox>
              </Select.Popover>
            </Select>
          </Modal.Body>
          <Modal.Footer>
            <Button variant="secondary" onPress={() => setOpen(false)}>取消创建</Button>
            <Button onPress={() => { onCreate({username, password, role, name}); setOpen(false); }}>保存用户</Button>
          </Modal.Footer>
        </Modal.Dialog></Modal.Container></Modal.Backdrop>
      </Modal>
    </>
  );
}

/* ── 系统设置 ──────────────────────────────────────────────────── */
export function Settings({notify, settings, refreshSettings}) {
  const [maxConcurrent, setMaxConcurrent] = useState(String(settings.max_concurrent_scans ?? 3));
  const [timeout, setTimeout_] = useState(String(settings.timeout_seconds ?? 600));
  const [pending, setPending] = useState(false);

  useEffect(() => {
    setMaxConcurrent(String(settings.max_concurrent_scans ?? 3));
    setTimeout_(String(settings.timeout_seconds ?? 600));
  }, [settings]);

  const save = async () => {
    setPending(true);
    try {
      await put("/api/settings", {
        max_concurrent_scans: parseInt(maxConcurrent, 10) || 3,
        timeout_seconds: parseInt(timeout, 10) || 600,
      });
      notify("设置已保存", "success");
      refreshSettings();
    } catch (e) {
      notify(e.message, "danger");
    } finally {
      setPending(false);
    }
  };

  const toggle = async (key) => {
    try {
      await put("/api/settings", {[key]: !settings[key]});
      notify("开关已更新", "success");
      refreshSettings();
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <PageHeader title="系统设置" subtitle="扫描配置 · AI 引擎 · 安全治理 · 平台信息" />
      <Card className="flex flex-col gap-4 p-4">
        <FormField label="最大并发扫描数">
          <Input value={maxConcurrent} onChange={setMaxConcurrent} />
        </FormField>
        <FormField label="扫描超时（秒）">
          <Input value={timeout} onChange={setTimeout_} />
        </FormField>
        <div>
          <Button isPending={pending} onPress={save}>保存扫描设置</Button>
        </div>
      </Card>
      <Card className="flex flex-col gap-3 p-4">
        <p className="text-base font-semibold text-foreground">安全治理</p>
        <GovSwitch label="登录保护（auth_enabled）" desc={settings.auth_enabled ? "已开启 — 所有 /api 接口要求登录" : "已关闭 — 接口免登录"} value={Boolean(settings.auth_enabled)} onChange={() => toggle("auth_enabled")} />
        <GovSwitch label="人机协同审批（approval_mode）" desc={settings.approval_mode ? "已开启 — 高危操作需审批" : "已关闭 — 直接执行"} value={Boolean(settings.approval_mode)} onChange={() => toggle("approval_mode")} />
        <GovSwitch label="C2 框架（c2_enabled）" desc="默认关闭 — 入口隐藏，路由禁用" value={Boolean(settings.c2_enabled)} onChange={() => toggle("c2_enabled")} />
        <GovSwitch label="WebShell（webshell_enabled）" desc="默认关闭 — 入口隐藏，路由禁用" value={Boolean(settings.webshell_enabled)} onChange={() => toggle("webshell_enabled")} />
        <GovSwitch label="终端（terminal_enabled）" desc="默认关闭 — 入口隐藏，路由 403" value={Boolean(settings.terminal_enabled)} onChange={() => toggle("terminal_enabled")} />
      </Card>
      <Card className="flex flex-col gap-2 p-4">
        <p className="text-base font-semibold text-foreground">平台信息</p>
        <p className="text-sm text-muted-foreground">平台名称：LinkSec·AutoTest AI</p>
        <p className="text-sm text-muted-foreground">版本：v{VERSION}（UI）</p>
        <p className="text-sm text-muted-foreground">后端：{BACKEND_NOTE}</p>
        <p className="text-sm text-muted-foreground">扫描引擎：Kali 工具链</p>
      </Card>
    </div>
  );
}

function GovSwitch({label, desc, value, onChange}) {
  return (
    <div className="flex items-center justify-between rounded-md border border-border p-3">
      <div className="flex flex-col">
        <p className="text-sm font-semibold text-foreground">{label}</p>
        <p className="text-xs text-muted-foreground">{desc}</p>
      </div>
      <Switch isSelected={value} onValueChange={onChange}>
        <Switch.Content>
          <Switch.Control>
            <Switch.Thumb />
          </Switch.Control>
        </Switch.Content>
      </Switch>
    </div>
  );
}
