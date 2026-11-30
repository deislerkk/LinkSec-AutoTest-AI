// 分析报告页面组：AI 分析 / Token 用量 / 审计日志 / 扫描历史。
import {useCallback, useEffect, useState} from "react";
import {Button, Card, Chip, Input, Label, Select, ListBox, TextField} from "@heroui/react";
import PageHeader from "../components/PageHeader";
import FormField from "../components/FormField";
import {IconBrain, IconDownload} from "../components/icons";
import {get, post} from "../api";

/* ── AI 分析 ──────────────────────────────────────────────────── */
export function AI({notify}) {
  const [prompt, setPrompt] = useState("分析 192.168.10.0/24 的暴露面与风险");
  const [mode, setMode] = useState("single");
  const [result, setResult] = useState(null);
  const [pending, setPending] = useState(false);

  const run = async () => {
    setPending(true);
    try {
      const d = await post("/api/ai/orchestrate", {goal: prompt, mode});
      setResult(d);
    } catch (e) {
      notify(e.message, "danger");
    } finally {
      setPending(false);
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <PageHeader title="AI 分析" subtitle="多模式编排（单智能体/深度/计划-执行/监督）" />
      <Card className="flex flex-col gap-4 p-4">
        <FormField label="分析目标" isRequired>
          <TextField value={prompt} onChange={setPrompt}>
            <Label>分析目标</Label>
            <Input placeholder="目标或风险描述" />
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
        <div>
          <Button isPending={pending} startContent={<IconBrain className="size-4" />} onPress={run}>
            启动分析
          </Button>
        </div>
        {result ? (
          <div className="flex flex-col gap-3 border-t border-border pt-4">
            {(result.parts || []).map((p, i) => (
              <div key={i} className="rounded-md border border-border p-3">
                <p className="text-sm font-semibold text-foreground">{p.expert}</p>
                <p className="mt-1 text-sm text-muted-foreground whitespace-pre-wrap">{p.output}</p>
              </div>
            ))}
            {result.summary ? (
              <p className="text-sm text-foreground whitespace-pre-wrap">{result.summary}</p>
            ) : null}
            {result.analysis ? (
              <p className="text-sm text-foreground whitespace-pre-wrap">{result.analysis}</p>
            ) : null}
          </div>
        ) : null}
      </Card>
    </div>
  );
}

/* ── Token 用量 ──────────────────────────────────────────────────── */
export function Tokens({notify}) {
  const [scope, setScope] = useState("conversation");
  const [items, setItems] = useState([]);
  const [stats, setStats] = useState(null);
  const load = useCallback(async () => {
    try {
      setItems(await get(`/api/ai/tokens?scope=${scope}`));
      setStats(await get("/api/ai/tokens/stats"));
    } catch (e) {
      notify(e.message, "danger");
    }
  }, [notify, scope]);
  useEffect(() => {
    load();
  }, [load]);
  return (
    <div className="flex flex-col gap-6">
      <PageHeader title="Token 用量" subtitle="按单个任务 / 单次对话统计输入、输出 Token（非全局汇总）" />
      <Card className="flex items-center gap-3 p-4">
        <Select className="w-64" selectedKey={scope} onSelectionChange={setScope} label="统计维度">
          <Select.Trigger><Select.Value /><Select.Indicator /></Select.Trigger>
          <Select.Popover>
            <ListBox aria-label="统计维度">
              <ListBox.Item id="conversation" textValue="对话维度">对话维度</ListBox.Item>
              <ListBox.Item id="task" textValue="任务维度">任务维度</ListBox.Item>
            </ListBox>
          </Select.Popover>
        </Select>
        <Chip color="accent" size="sm" variant="flat">对话 {stats?.conversations ?? 0} 个</Chip>
        <Chip color="neutral" size="sm" variant="flat">任务 {stats?.tasks ?? 0} 个</Chip>
        <Chip color="neutral" size="sm" variant="flat">记录 {stats?.records ?? 0} 条</Chip>
      </Card>
      <Card className="overflow-x-auto p-4">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-border text-left text-muted-foreground">
              <th className="p-2">ID</th>
              <th className="p-2">{scope === "conversation" ? "对话主题" : "任务名称"}</th>
              <th className="p-2">调用次数</th>
              <th className="p-2">输入 Tokens</th>
              <th className="p-2">输出 Tokens</th>
              <th className="p-2">合计</th>
            </tr>
          </thead>
          <tbody>
            {items.map((r) => (
              <tr key={r.scope_id} className="border-b border-border">
                <td className="p-2"><Chip color="neutral" size="sm" variant="flat">{String(r.scope_id).slice(0, 16)}</Chip></td>
                <td className="p-2 text-foreground">{r.title}</td>
                <td className="p-2 text-foreground">{r.messages}</td>
                <td className="p-2 text-foreground">{r.prompt_tokens}</td>
                <td className="p-2 text-foreground">{r.completion_tokens}</td>
                <td className="p-2 font-semibold text-foreground">{r.total_tokens}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}

/* ── 审计日志 ──────────────────────────────────────────────────── */
export function Audit({notify}) {
  const [items, setItems] = useState([]);
  const load = useCallback(async () => {
    try {
      const d = await get("/api/audit");
      setItems(d?.data || []);
    } catch (e) {
      notify(e.message, "danger");
    }
  }, [notify]);
  useEffect(() => {
    load();
  }, [load]);
  return (
    <div className="flex flex-col gap-6">
      <PageHeader title="审计日志" subtitle="全平台操作留痕" />
      <Card className="overflow-x-auto p-4">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-border text-left text-muted-foreground">
              <th className="p-2">事件</th>
              <th className="p-2">详情</th>
              <th className="p-2">时间</th>
            </tr>
          </thead>
          <tbody>
            {items.map((a) => (
              <tr key={a.id} className="border-b border-border">
                <td className="p-2"><Chip color="accent" size="sm" variant="flat">{a.event}</Chip></td>
                <td className="p-2 text-foreground">{a.detail}</td>
                <td className="p-2 text-muted-foreground">{a.created_at}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}

/* ── 扫描历史 ──────────────────────────────────────────────────── */
export function History({notify}) {
  const [items, setItems] = useState([]);
  const load = useCallback(async () => {
    try {
      const s = await get("/api/scans");
      setItems(s.filter((x) => x.status !== "running"));
    } catch (e) {
      notify(e.message, "danger");
    }
  }, [notify]);
  useEffect(() => {
    load();
  }, [load]);

  const exportReport = async (sid, format) => {
    try {
      const resp = await fetch(`/api/ai/report/${sid}/export?format=${format}`, {
        headers: {Authorization: `Bearer ${localStorage.getItem("linksec-token") || ""}`},
      });
      if (!resp.ok) throw new Error(`导出失败 HTTP ${resp.status}`);
      const blob = await resp.blob();
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `report_${sid}.${format}`;
      a.click();
      notify("报告已导出", "success");
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <PageHeader title="扫描历史" subtitle={`共 ${items.length} 次历史扫描记录`} />
      <Card className="overflow-x-auto p-4">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-border text-left text-muted-foreground">
              <th className="p-2">目标</th>
              <th className="p-2">配置</th>
              <th className="p-2">主机</th>
              <th className="p-2">漏洞</th>
              <th className="p-2">风险分</th>
              <th className="p-2">状态</th>
              <th className="p-2">操作</th>
            </tr>
          </thead>
          <tbody>
            {items.map((s) => (
              <tr key={s.id} className="border-b border-border">
                <td className="p-2 text-foreground">{s.target}</td>
                <td className="p-2 text-muted-foreground">{s.profile_name}</td>
                <td className="p-2 text-foreground">{s.hosts?.length ?? 0}</td>
                <td className="p-2 text-risk-critical">{s.vuln_ids?.length ?? 0}</td>
                <td className="p-2 text-foreground">{s.risk_score ?? 0}</td>
                <td className="p-2">
                  <Chip color={s.status === "completed" ? "success" : s.status === "failed" ? "danger" : "warning"} size="sm" variant="flat">
                    {s.status}
                  </Chip>
                </td>
                <td className="p-2">
                  <Button size="sm" variant="secondary" startContent={<IconDownload className="size-4" />} onPress={() => exportReport(s.id, "pdf")}>
                    导出报告
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}
