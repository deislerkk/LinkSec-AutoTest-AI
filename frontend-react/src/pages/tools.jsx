// 工具巡检 + 源码审计页面。
import {useCallback, useEffect, useState} from "react";
import {Button, Card, Chip, Input, Label, ListBox, Modal, ProgressBar, Select, TextField} from "@heroui/react";
import PageHeader from "../components/PageHeader";
import FormField from "../components/FormField";
import SevChip from "../components/SevChip";
import {IconRefresh, IconWand, IconFileSearch, IconPlaylistAdd} from "../components/icons";
import {get, post} from "../api";

/* ── 工具巡检 ──────────────────────────────────────────────────── */
export function Tools({notify}) {
  const [data, setData] = useState(null);
  const [pending, setPending] = useState(false);
  const [report, setReport] = useState(null);

  const load = useCallback(async () => {
    try {
      setData(await get("/api/tools/status"));
    } catch (e) {
      notify(e.message, "danger");
    }
  }, [notify]);

  useEffect(() => {
    load();
  }, [load]);

  const repairAll = async () => {
    setPending(true);
    try {
      const d = await post("/api/tools/repair-all", {});
      setReport(d);
      load();
    } catch (e) {
      notify(e.message, "danger");
    } finally {
      setPending(false);
    }
  };

  const installOne = async (tool) => {
    try {
      const d = await post("/api/tools/install", {tool});
      notify(d.ok ? `${tool} 已安装` : d.message, d.ok ? "success" : "danger");
      load();
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  const total = data?.total ?? 0;
  const available = data?.available ?? 0;
  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="工具巡检"
        subtitle={`渗透工具链健康检查 · ${available}/${total} 就绪`}
        actions={
          <>
            <Button isPending={pending} startContent={<IconWand className="size-4" />} onPress={repairAll}>
              自动修复全部缺失
            </Button>
            <Button variant="secondary" startContent={<IconRefresh className="size-4" />} onPress={load}>
              立即巡检
            </Button>
          </>
        }
      />
      {total > 0 ? (
        <ProgressBar value={(available / total) * 100}>
          <Label>工具链健康度</Label>
          <ProgressBar.Output />
        </ProgressBar>
      ) : null}
      <Card className="overflow-x-auto p-4">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-border text-left text-muted-foreground">
              <th className="p-2">工具</th>
              <th className="p-2">用途</th>
              <th className="p-2">状态</th>
              <th className="p-2">版本</th>
              <th className="p-2">修复动作</th>
            </tr>
          </thead>
          <tbody>
            {(data?.tools || []).map((t) => (
              <tr key={t.name} className="border-b border-border">
                <td className="p-2 font-mono text-foreground">{t.name}</td>
                <td className="p-2 text-muted-foreground">{t.desc}</td>
                <td className="p-2">
                  <Chip color={t.available ? "success" : "danger"} size="sm" variant="flat">
                    {t.available ? "可用" : "缺失"}
                  </Chip>
                </td>
                <td className="p-2 text-muted-foreground">{t.version || "—"}</td>
                <td className="p-2">
                  {t.available ? (
                    "—"
                  ) : (
                    <Button size="sm" variant="secondary" onPress={() => installOne(t.name)}>
                      修复工具
                    </Button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
      {report ? (
        <Modal isOpen onOpenChange={(o) => !o && setReport(null)}>
          <Modal.Backdrop>
            <Modal.Container>
              <Modal.Dialog>
                <Modal.CloseTrigger />
                <Modal.Header>
                  <Modal.Heading>自动修复结果</Modal.Heading>
                </Modal.Header>
                <Modal.Body className="flex max-h-[50vh] flex-col gap-2 overflow-y-auto">
                  <p className="text-sm text-foreground">{report.summary}</p>
                  {(report.repaired || []).map((r) => (
                    <p key={r.name} className="text-sm text-success">已修复 {r.name}</p>
                  ))}
                  {(report.failed || []).map((f) => (
                    <p key={f.name} className="text-sm text-danger">{f.name}：{f.reason}</p>
                  ))}
                </Modal.Body>
              </Modal.Dialog>
            </Modal.Container>
          </Modal.Backdrop>
        </Modal>
      ) : null}
    </div>
  );
}

/* ── 源码审计 ──────────────────────────────────────────────────── */
export function CodeAudit({notify}) {
  const [requirement, setRequirement] = useState("重点审计用户模块的越权与 SQL 注入，以及硬编码密钥");
  const [repoPath, setRepoPath] = useState("");
  const [plan, setPlan] = useState(null);
  const [jobs, setJobs] = useState([]);
  const [job, setJob] = useState(null);
  const [pending, setPending] = useState(false);

  const loadJobs = useCallback(async () => {
    try {
      setJobs(await get("/api/code-audit/jobs"));
    } catch (e) {
      notify(e.message, "danger");
    }
  }, [notify]);

  useEffect(() => {
    loadJobs();
  }, [loadJobs]);

  const genPlan = async () => {
    setPending(true);
    try {
      const d = await post("/api/code-audit/plan", {repo_path: repoPath, requirement});
      setPlan(d.plan);
      notify(`审计计划已生成：${d.plan?.tasks?.length ?? 0} 个任务`, "success");
    } catch (e) {
      notify(e.message, "danger");
    } finally {
      setPending(false);
    }
  };

  const startJob = async () => {
    setPending(true);
    try {
      const d = await post("/api/code-audit/jobs", {repo_path: repoPath, requirement, plan});
      pollJob(d.job_id);
    } catch (e) {
      notify(e.message, "danger");
    } finally {
      setPending(false);
    }
  };

  const pollJob = async (jid) => {
    try {
      const j = await get(`/api/code-audit/jobs/${jid}`);
      setJob(j);
      if (["pending", "planning", "running"].includes(j.status)) {
        setTimeout(() => pollJob(jid), 1500);
      } else {
        loadJobs();
      }
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  const sev = job?.result?.severity_count || {};
  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="源码审计"
        subtitle="自然语言描述审计需求 → AI 生成扫描计划 → 异步审计 → 可视化发现"
      />
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card className="flex flex-col gap-4 p-4">
          <FormField label="自然语言需求" isRequired>
            <TextField value={requirement} onChange={setRequirement}>
              <Label>自然语言需求</Label>
              <Input placeholder="如：重点审计用户模块的越权与 SQL 注入" />
            </TextField>
          </FormField>
          <FormField label="仓库路径（可选）">
            <TextField value={repoPath} onChange={setRepoPath}>
              <Label>仓库路径（可选）</Label>
              <Input placeholder="/opt/repo" />
            </TextField>
          </FormField>
          <div className="flex gap-3">
            <Button isPending={pending} startContent={<IconFileSearch className="size-4" />} onPress={genPlan}>
              生成审计计划
            </Button>
            {plan ? (
              <Button startContent={<IconPlaylistAdd className="size-4" />} onPress={startJob}>
                确认并启动审计
              </Button>
            ) : null}
          </div>
          {plan ? (
            <div className="flex flex-col gap-2 border-t border-border pt-4">
              <p className="text-sm text-muted-foreground">{plan.rationale}</p>
              {(plan.tasks || []).map((t, i) => (
                <p key={i} className="text-sm text-foreground">
                  {i + 1}. {t.name} <Chip color="neutral" size="sm" variant="flat">{t.path || "整仓"}</Chip>
                </p>
              ))}
            </div>
          ) : null}
        </Card>
        <Card className="flex flex-col gap-3 p-4">
          <div className="flex items-center gap-3">
            <Chip color={job?.status === "done" ? "success" : job?.status === "failed" ? "danger" : "accent"} size="sm" variant="flat">
              {job?.status || "未启动"}
            </Chip>
            <p className="text-sm text-muted-foreground">{job?.id || "—"}</p>
          </div>
          <div className="grid grid-cols-4 gap-3">
            <Card className="p-3 text-center"><p className="text-xs text-muted-foreground">发现总数</p><p className="text-xl font-bold text-foreground">{job?.result?.comments?.length ?? 0}</p></Card>
            <Card className="p-3 text-center"><p className="text-xs text-muted-foreground">严重</p><p className="text-xl font-bold text-risk-critical">{sev.critical ?? 0}</p></Card>
            <Card className="p-3 text-center"><p className="text-xs text-muted-foreground">高危</p><p className="text-xl font-bold text-risk-high">{sev.high ?? 0}</p></Card>
            <Card className="p-3 text-center"><p className="text-xs text-muted-foreground">中/低</p><p className="text-xl font-bold text-foreground">{(sev.medium ?? 0) + (sev.low ?? 0)}</p></Card>
          </div>
          <div className="flex max-h-80 flex-col gap-2 overflow-y-auto">
            {(job?.result?.comments || []).map((c, i) => (
              <div key={i} className="rounded-md border border-border p-3">
                <div className="flex items-center gap-2">
                  <SevChip severity={c.severity} />
                  <p className="text-sm font-semibold text-foreground">{c.category}</p>
                  <p className="font-mono text-xs text-muted-foreground">{c.path}:{c.startLine}</p>
                </div>
                <p className="mt-1 text-sm text-foreground">{c.content}</p>
                <p className="mt-1 text-xs text-muted-foreground">建议：{c.suggestionCode}</p>
              </div>
            ))}
          </div>
          <div className="flex flex-col gap-1 border-t border-border pt-3 font-mono text-xs text-muted-foreground">
            {(job?.logs || []).slice(-8).map((l, i) => (
              <p key={i}>{l}</p>
            ))}
          </div>
        </Card>
      </div>
      <Card className="overflow-x-auto p-4">
        <p className="mb-3 text-base font-semibold text-foreground">历史作业</p>
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-border text-left text-muted-foreground">
              <th className="p-2">作业</th>
              <th className="p-2">需求</th>
              <th className="p-2">状态</th>
              <th className="p-2">发现</th>
              <th className="p-2">引擎</th>
            </tr>
          </thead>
          <tbody>
            {jobs.map((j) => (
              <tr key={j.id} className="border-b border-border">
                <td className="p-2"><Chip color="neutral" size="sm" variant="flat">{j.id}</Chip></td>
                <td className="p-2 text-foreground">{j.requirement}</td>
                <td className="p-2"><Chip color={j.status === "done" ? "success" : "warning"} size="sm" variant="flat">{j.status}</Chip></td>
                <td className="p-2 text-foreground">{j.result?.comments?.length ?? "—"}</td>
                <td className="p-2 text-muted-foreground">{j.result?.engine || "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}

var _selectUnused = Select; // 保持 barrel 引用一致性（部分构建器 tree-shake 检查）
