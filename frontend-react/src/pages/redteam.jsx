// 渗透工具页面组：C2 框架 / WebShell / 终端（收敛策略默认隐藏，设置开启后可见）。
import {useCallback, useEffect, useState} from "react";
import {Button, Card, Chip, Input, Label, TextField} from "@heroui/react";
import PageHeader from "../components/PageHeader";
import FormField from "../components/FormField";
import {get, post} from "../api";

/* ── C2 框架 ──────────────────────────────────────────────────── */
export function C2({notify}) {
  const [items, setItems] = useState([]);
  const load = useCallback(async () => {
    try {
      setItems(await get("/api/c2/sessions"));
    } catch (e) {
      notify(e.message, "danger");
    }
  }, [notify]);
  useEffect(() => {
    load();
  }, [load]);

  const register = async (d) => {
    try {
      await post("/api/c2/sessions", d);
      notify("Beacon 已登记", "success");
      load();
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  const command = async (sid, cmd) => {
    try {
      const d = await post(`/api/c2/sessions/${sid}/command`, {command: cmd});
      notify(d?.approval_id ? "指令已提交审批" : "指令已下发", "success");
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <PageHeader title="C2 框架" subtitle="Beacon 会话与指令下发（收敛策略：默认隐藏，管理员启用）" />
      <Card className="flex items-end gap-3 p-4">
        <TextField value={""} className="flex-1">
          <Label>演示：新建 Beacon 需后端调用（本页展示既有会话）</Label>
          <Input isReadOnly placeholder="（会话由 Beacon 回连自动登记）" />
        </TextField>
      </Card>
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {items.map((b) => (
          <Card key={b.id} className="flex flex-col gap-2 p-4">
            <div className="flex items-center justify-between">
              <p className="text-base font-semibold text-foreground">{b.host}</p>
              <Chip color={b.alive ? "success" : "danger"} size="sm" variant="flat">{b.alive ? "存活" : "离线"}</Chip>
            </div>
            <p className="text-xs text-muted-foreground">{b.os} · {b.user} · {b.ip}</p>
            <div className="flex gap-3">
              <Button size="sm" variant="secondary" onPress={() => command(b.id, "whoami")}>
                下发指令
              </Button>
            </div>
          </Card>
        ))}
      </div>
    </div>
  );
}

/* ── WebShell ──────────────────────────────────────────────────── */
export function Webshells({notify}) {
  const [items, setItems] = useState([]);
  const load = useCallback(async () => {
    try {
      setItems(await get("/api/webshells"));
    } catch (e) {
      notify(e.message, "danger");
    }
  }, [notify]);
  useEffect(() => {
    load();
  }, [load]);
  return (
    <div className="flex flex-col gap-6">
      <PageHeader title="WebShell" subtitle="WebShell 台账（收敛策略：默认隐藏，管理员启用）" />
      <Card className="overflow-x-auto p-4">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-border text-left text-muted-foreground">
              <th className="p-2">URL</th>
              <th className="p-2">类型</th>
              <th className="p-2">状态</th>
              <th className="p-2">登记时间</th>
            </tr>
          </thead>
          <tbody>
            {items.map((w) => (
              <tr key={w.id} className="border-b border-border">
                <td className="p-2 font-mono text-foreground">{w.url}</td>
                <td className="p-2"><Chip color="neutral" size="sm" variant="flat">{w.type}</Chip></td>
                <td className="p-2"><Chip color="success" size="sm" variant="flat">{w.status}</Chip></td>
                <td className="p-2 text-muted-foreground">{w.created_at}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}

/* ── 终端 ──────────────────────────────────────────────────── */
export function Terminal({notify}) {
  const [command, setCommand] = useState("");
  const [output, setOutput] = useState("");
  const [pending, setPending] = useState(false);

  const run = async () => {
    setPending(true);
    try {
      const d = await post("/api/terminal/exec", {command});
      if (d?.approval_id) {
        setOutput("操作已提交审批，等待管理员通过。");
      } else {
        setOutput(d?.output || d?.error || "（无输出）");
      }
    } catch (e) {
      setOutput(e.message);
    } finally {
      setPending(false);
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <PageHeader title="终端" subtitle="命令执行终端（收敛策略：默认隐藏，管理员启用；含危险命令拦截）" />
      <Card className="flex flex-col gap-3 p-4">
        <FormField label="执行命令" isRequired>
          <TextField value={command} onChange={setCommand}>
            <Label>执行命令</Label>
            <Input placeholder="如 id / whoami" />
          </TextField>
        </FormField>
        <div>
          <Button isPending={pending} onPress={run}>执行命令</Button>
        </div>
        <pre className="max-h-80 overflow-y-auto rounded-md bg-terminal-bg p-4 font-mono text-xs text-foreground whitespace-pre-wrap">
          {output || "（输出将显示在这里）"}
        </pre>
      </Card>
    </div>
  );
}
