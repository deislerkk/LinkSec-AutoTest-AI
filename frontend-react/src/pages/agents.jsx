// 智能体管理：列表 / 编排中心 / 执行记录（Tabs）。
import {useCallback, useEffect, useState} from "react";
import {Button, Card, Chip, Input, Label, ListBox, Modal, Select, Switch, Tabs, TextField} from "@heroui/react";
import PageHeader from "../components/PageHeader";
import FormField from "../components/FormField";
import ConfirmDestructive from "../components/ConfirmDestructive";
import {IconPlus, IconRobot} from "../components/icons";
import {del, get, post, put} from "../api";

export default function Agents({notify}) {
  const [tab, setTab] = useState("list");
  const [items, setItems] = useState([]);
  const [runs, setRuns] = useState([]);
  const [result, setResult] = useState(null);

  const load = useCallback(async () => {
    try {
      setItems(await get("/api/agents"));
      setRuns(await get("/api/agents/runs"));
    } catch (e) {
      notify(e.message, "danger");
    }
  }, [notify]);

  useEffect(() => {
    load();
  }, [load]);

  const toggle = async (id) => {
    try {
      await post(`/api/agents/${id}/toggle`, {});
      notify("智能体状态已切换", "success");
      load();
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  const remove = async (id) => {
    try {
      await del(`/api/agents/${id}`);
      notify("智能体已删除", "success");
      load();
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="智能体管理"
        subtitle="命名智能体 · 职责与工具白名单 · 编排中心 · 执行记录"
        actions={
          <AgentForm notify={notify} onDone={load} />
        }
      />
      <Tabs selectedKey={tab} onSelectionChange={setTab} className="w-full">
        <Tabs.ListContainer>
          <Tabs.List aria-label="智能体页签">
            <Tabs.Tab id="list">智能体列表</Tabs.Tab>
            <Tabs.Tab id="orch">编排中心</Tabs.Tab>
            <Tabs.Tab id="runs">执行记录</Tabs.Tab>
          </Tabs.List>
        </Tabs.ListContainer>
      </Tabs>

      {tab === "list" ? (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {items.map((a) => (
            <Card key={a.id} className="flex flex-col gap-3 p-4">
              <div className="flex items-center justify-between">
                <p className="text-base font-semibold text-foreground">{a.name}</p>
                <div className="flex items-center gap-2">
                  <Chip color={a.enabled ? "success" : "warning"} size="sm" variant="flat">
                    {a.enabled ? "启用" : "禁用"}
                  </Chip>
                  {a.builtin ? <Chip color="neutral" size="sm" variant="flat">内置</Chip> : null}
                </div>
              </div>
              <p className="text-sm text-muted-foreground">{a.role}{a.model ? ` · ${a.model}` : ""}</p>
              <p className="line-clamp-2 text-xs text-muted-foreground">{a.prompt}</p>
              <div className="flex flex-wrap gap-1">
                {(a.tools || []).map((t) => (
                  <Chip key={t} color="neutral" size="sm" variant="flat">{t}</Chip>
                ))}
                {!a.tools?.length ? <span className="text-xs text-muted-foreground">无工具（纯分析）</span> : null}
              </div>
              <div className="flex gap-3">
                <RunAgentForm agent={a} notify={notify} onResult={setResult} />
                <Button size="sm" variant="secondary" onPress={() => toggle(a.id)}>
                  {a.enabled ? "停用智能体" : "启用智能体"}
                </Button>
                {!a.builtin ? (
                  <ConfirmDestructive
                    title="删除智能体？"
                    description={`将永久删除智能体「${a.name}」。`}
                    actionLabel="删除智能体"
                    onConfirm={() => remove(a.id)}
                    trigger={<Button size="sm" variant="danger-soft">删除智能体</Button>}
                  />
                ) : null}
              </div>
            </Card>
          ))}
        </div>
      ) : null}

      {tab === "orch" ? (
        <OrchestrateForm notify={notify} agents={items.filter((a) => a.enabled)} onResult={setResult} />
      ) : null}

      {tab === "runs" ? (
        <Card className="overflow-x-auto p-4">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-border text-left text-muted-foreground">
                <th className="p-2">类型</th>
                <th className="p-2">智能体</th>
                <th className="p-2">目标</th>
                <th className="p-2">工具调用</th>
                <th className="p-2">状态</th>
                <th className="p-2">时间</th>
              </tr>
            </thead>
            <tbody>
              {runs.map((r) => (
                <tr key={r.id} className="border-b border-border">
                  <td className="p-2"><Chip color="neutral" size="sm" variant="flat">{r.kind === "orchestrate" ? "编排中心" : "单智能体"}</Chip></td>
                  <td className="p-2 text-foreground">{r.agent_name}</td>
                  <td className="p-2 text-muted-foreground">{r.goal}</td>
                  <td className="p-2 text-foreground">{r.tool_calls}</td>
                  <td className="p-2"><Chip color={r.status === "success" ? "success" : "danger"} size="sm" variant="flat">{r.status}</Chip></td>
                  <td className="p-2 text-muted-foreground">{r.created_at}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      ) : null}

      {result ? (
        <Modal isOpen onOpenChange={(o) => !o && setResult(null)}>
          <Modal.Backdrop>
            <Modal.Container>
              <Modal.Dialog className="sm:max-w-[640px]">
                <Modal.CloseTrigger />
                <Modal.Header>
                  <Modal.Heading>{result.agent || "执行结果"}</Modal.Heading>
                </Modal.Header>
                <Modal.Body className="flex max-h-[60vh] flex-col gap-3 overflow-y-auto">
                  {(result.tool_calls || []).map((c, i) => (
                    <div key={i} className="rounded-md border border-border p-3 font-mono text-xs text-foreground">
                      [{c.tool}] {c.result}
                    </div>
                  ))}
                  <p className="text-sm text-foreground whitespace-pre-wrap">{result.analysis || result.summary}</p>
                </Modal.Body>
              </Modal.Dialog>
            </Modal.Container>
          </Modal.Backdrop>
        </Modal>
      ) : null}
    </div>
  );
}

function AgentForm({notify, onDone}) {
  const [open, setOpen] = useState(false);
  const [id, setId] = useState("");
  const [name, setName] = useState("");
  const [role, setRole] = useState("");
  const [prompt, setPrompt] = useState("");
  const [error, setError] = useState("");
  return (
    <>
      <Button startContent={<IconPlus className="size-4" />} onPress={() => setOpen(true)}>
        新建智能体
      </Button>
      <Modal isOpen={open} onOpenChange={setOpen}>
        <Modal.Backdrop>
          <Modal.Container>
            <Modal.Dialog>
              <Modal.CloseTrigger />
              <Modal.Header>
                <Modal.Heading>新建智能体</Modal.Heading>
              </Modal.Header>
              <Modal.Body className="flex flex-col gap-4">
                <FormField label="智能体 ID（小写字母/数字/下划线）" isRequired error={error}>
                  <Input value={id} onChange={setId} placeholder="如 redteam" />
                </FormField>
                <FormField label="名称" isRequired>
                  <Input value={name} onChange={setName} placeholder="如 红队指挥" />
                </FormField>
                <FormField label="职责">
                  <Input value={role} onChange={setRole} placeholder="如 指挥协调" />
                </FormField>
                <FormField label="系统提示词">
                  <TextField value={prompt} onChange={setPrompt}>
                    <Label>系统提示词</Label>
                    <Input placeholder="职责与行为边界" />
                  </TextField>
                </FormField>
              </Modal.Body>
              <Modal.Footer>
                <Button variant="secondary" onPress={() => setOpen(false)}>取消创建</Button>
                <Button
                  onPress={async () => {
                    if (!id || !name) {
                      setError("ID 与名称不能为空");
                      return;
                    }
                    try {
                      await post("/api/agents", {id, name, role, prompt, tools: []});
                      notify("智能体已创建", "success");
                      setOpen(false);
                      onDone();
                    } catch (e) {
                      setError(e.message);
                    }
                  }}
                >
                  保存智能体
                </Button>
              </Modal.Footer>
            </Modal.Dialog>
          </Modal.Container>
        </Modal.Backdrop>
      </Modal>
    </>
  );
}

function RunAgentForm({agent, notify, onResult}) {
  const [open, setOpen] = useState(false);
  const [goal, setGoal] = useState("");
  const [pending, setPending] = useState(false);
  return (
    <>
      <Button size="sm" startContent={<IconRobot className="size-4" />} isDisabled={!agent.enabled} onPress={() => setOpen(true)}>
        运行智能体
      </Button>
      <Modal isOpen={open} onOpenChange={setOpen}>
        <Modal.Backdrop>
          <Modal.Container>
            <Modal.Dialog>
              <Modal.CloseTrigger />
              <Modal.Header>
                <Modal.Heading>运行智能体 {agent.name}</Modal.Heading>
              </Modal.Header>
              <Modal.Body className="flex flex-col gap-4">
                <FormField label="目标 / 任务描述" isRequired>
                  <TextField value={goal} onChange={setGoal}>
                    <Label>目标 / 任务描述</Label>
                    <Input placeholder="如：评估 192.168.10.0/24 的暴露面" />
                  </TextField>
                </FormField>
                <p className="text-xs text-muted-foreground">
                  白名单工具：{agent.tools?.length ? agent.tools.join("、") : "无（纯分析）"}
                </p>
              </Modal.Body>
              <Modal.Footer>
                <Button variant="secondary" onPress={() => setOpen(false)}>取消运行</Button>
                <Button
                  isPending={pending}
                  onPress={async () => {
                    if (!goal) return;
                    setPending(true);
                    try {
                      const d = await post(`/api/agents/${agent.id}/run`, {goal});
                      onResult(d);
                      setOpen(false);
                    } catch (e) {
                      notify(e.message, "danger");
                    } finally {
                      setPending(false);
                    }
                  }}
                >
                  执行任务
                </Button>
              </Modal.Footer>
            </Modal.Dialog>
          </Modal.Container>
        </Modal.Backdrop>
      </Modal>
    </>
  );
}

function OrchestrateForm({notify, agents, onResult}) {
  const [goal, setGoal] = useState("");
  const [mode, setMode] = useState("supervisor");
  const [selected, setSelected] = useState(() => new Set(agents.map((a) => a.id)));
  const [pending, setPending] = useState(false);
  return (
    <Card className="flex flex-col gap-4 p-4">
      <FormField label="编排目标" isRequired>
        <TextField value={goal} onChange={setGoal}>
          <Label>编排目标</Label>
          <Input placeholder="如：对 192.168.10.0/24 开展完整安全评估" />
        </TextField>
      </FormField>
      <Select className="w-64" selectedKey={mode} onSelectionChange={setMode} label="编排模式">
        <Select.Trigger>
          <Select.Value />
          <Select.Indicator />
        </Select.Trigger>
        <Select.Popover>
          <ListBox aria-label="编排模式">
            <ListBox.Item id="single" textValue="单智能体">单智能体</ListBox.Item>
            <ListBox.Item id="deep" textValue="深度模式">深度模式</ListBox.Item>
            <ListBox.Item id="plan-execute" textValue="计划-执行">计划-执行</ListBox.Item>
            <ListBox.Item id="supervisor" textValue="监督模式">监督模式</ListBox.Item>
          </ListBox>
        </Select.Popover>
      </Select>
      <div className="flex flex-wrap gap-2">
        {agents.map((a) => (
          <Switch
            key={a.id}
            isSelected={selected.has(a.id)}
            onValueChange={(v) => {
              const s = new Set(selected);
              if (v) s.add(a.id);
              else s.delete(a.id);
              setSelected(s);
            }}
          >
            <Switch.Content>
              <Switch.Control>
                <Switch.Thumb />
              </Switch.Control>
              {a.name}（{a.role}）
            </Switch.Content>
          </Switch>
        ))}
      </div>
      <div>
        <Button
          isPending={pending}
          onPress={async () => {
            setPending(true);
            try {
              const d = await post("/api/agents/orchestrate", {goal, mode, agents: [...selected]});
              onResult({...d, agent: `编排中心（${d.agents?.length ?? 0} 智能体）`});
            } catch (e) {
              notify(e.message, "danger");
            } finally {
              setPending(false);
            }
          }}
        >
          启动编排
        </Button>
      </div>
    </Card>
  );
}
