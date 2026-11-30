// 作战中心页面组：总览 / 项目 / 扫描 / 漏洞 / 攻击链 / 资产 / 组件。
import {useCallback, useEffect, useState} from "react";
import {Button, Card, Chip, Input, Label, ListBox, Modal, Select, TextField} from "@heroui/react";
import PageHeader from "../components/PageHeader";
import SevChip from "../components/SevChip";
import FormField from "../components/FormField";
import ConfirmDestructive from "../components/ConfirmDestructive";
import {IconPlus, IconRadar, IconDownload, IconEye} from "../components/icons";
import {api, del, get, post, put} from "../api";

/* ── 总览面板 ──────────────────────────────────────────────────── */
export function Dashboard({notify}) {
  const [dash, setDash] = useState(null);
  const [target, setTarget] = useState("");
  const [profile, setProfile] = useState("quick_recon");
  const [pending, setPending] = useState(false);

  const load = useCallback(async () => {
    try {
      setDash(await get("/api/dashboard"));
    } catch (e) {
      notify(e.message, "danger");
    }
  }, [notify]);

  useEffect(() => {
    load();
  }, [load]);

  const startScan = async () => {
    if (!target) {
      notify("请先填写扫描目标", "danger");
      return;
    }
    setPending(true);
    try {
      await post("/api/scans", {target, profile});
      notify("扫描任务已创建", "success");
    } catch (e) {
      notify(e.message, "danger");
    } finally {
      setPending(false);
    }
  };

  const sev = dash?.by_severity || {};
  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="安全总览"
        subtitle="LinkSec·AutoTest AI — 实时安全态势"
        actions={
          <Button onPress={load} variant="secondary" size="sm">
            刷新数据
          </Button>
        }
      />
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Card className="p-4">
          <p className="text-sm text-muted-foreground">漏洞总数</p>
          <p className="text-3xl font-bold text-foreground">{dash?.total_vulns ?? "—"}</p>
        </Card>
        <Card className="p-4">
          <p className="text-sm text-muted-foreground">严重漏洞</p>
          <p className="text-3xl font-bold text-risk-critical">{sev.critical ?? "—"}</p>
        </Card>
        <Card className="p-4">
          <p className="text-sm text-muted-foreground">扫描任务</p>
          <p className="text-3xl font-bold text-foreground">{dash?.total_scans ?? "—"}</p>
        </Card>
        <Card className="p-4">
          <p className="text-sm text-muted-foreground">可用工具</p>
          <p className="text-3xl font-bold text-foreground">{dash?.tools_available ?? "—"}</p>
        </Card>
      </div>
      <Card className="flex flex-col gap-3 p-4">
        <p className="text-base font-semibold text-foreground">快速发起扫描</p>
        <div className="flex flex-wrap items-end gap-3">
          <TextField value={target} onChange={setTarget} className="min-w-64 flex-1">
            <Label>扫描目标</Label>
            <Input startContent={<IconRadar className="size-4" />} placeholder="IP / CIDR / 域名 / URL" />
          </TextField>
          <Select
            className="w-56"
            selectedKey={profile}
            onSelectionChange={(k) => setProfile(k)}
            label="扫描配置"
          >
            <Select.Trigger>
              <Select.Value />
              <Select.Indicator />
            </Select.Trigger>
            <Select.Popover>
              <ListBox aria-label="扫描配置">
                <ListBox.Item id="quick_recon" textValue="快速侦察">快速侦察（仅发现+端口）</ListBox.Item>
                <ListBox.Item id="full_pentest" textValue="全面渗透">全面渗透（含漏洞/Web）</ListBox.Item>
                <ListBox.Item id="aggressive" textValue="激进模式">激进模式（含爆破）</ListBox.Item>
                <ListBox.Item id="stealth" textValue="隐匿模式">隐匿模式</ListBox.Item>
                <ListBox.Item id="web_app_audit" textValue="Web应用审计">Web 应用审计</ListBox.Item>
              </ListBox>
            </Select.Popover>
          </Select>
          <Button isPending={pending} onPress={startScan}>
            创建扫描
          </Button>
        </div>
      </Card>
    </div>
  );
}

/* ── 项目管理（含报告预览/下载）────────────────────────────────── */
export function Projects({notify}) {
  const [items, setItems] = useState([]);
  const [preview, setPreview] = useState(null);

  const load = useCallback(async () => {
    try {
      setItems(await get("/api/projects"));
    } catch (e) {
      notify(e.message, "danger");
    }
  }, [notify]);

  useEffect(() => {
    load();
  }, [load]);

  const createProject = async (d) => {
    try {
      await post("/api/projects", d);
      notify("项目已创建", "success");
      load();
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  const removeProject = async (id) => {
    try {
      await del(`/api/projects/${id}`);
      notify("项目已删除", "success");
      load();
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  const openPreview = async (pid) => {
    try {
      const d = await get(`/api/ai/report/${pid}/preview`);
      setPreview(d);
    } catch (e) {
      notify("该项目暂无报告（请先完成关联扫描）", "danger");
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="项目管理"
        subtitle="渗透测试项目全生命周期管理 · 报告预览与多格式下载"
        actions={
          <CreateProjectForm onCreate={createProject} />
        }
      />
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {items.map((p) => (
          <Card key={p.id} className="flex flex-col gap-2 p-4">
            <div className="flex items-center justify-between">
              <p className="text-base font-semibold text-foreground">{p.name}</p>
              <Chip color="accent" size="sm" variant="flat">{p.status}</Chip>
            </div>
            <p className="text-sm text-muted-foreground">{p.description}</p>
            <p className="text-xs text-muted-foreground">
              目标 {p.scope?.length ?? 0} 个 · 关联漏洞 {p.vuln_ids?.length ?? 0} 个
            </p>
            <div className="flex gap-3">
              <Button variant="secondary" size="sm" startContent={<IconEye className="size-4" />} onPress={() => openPreview(p.id)}>
                查看报告
              </Button>
              <ConfirmDestructive
                title="删除项目？"
                description={`将永久删除项目「${p.name}」及其黑板数据。`}
                actionLabel="删除项目"
                onConfirm={() => removeProject(p.id)}
                trigger={
                  <Button variant="danger-soft" size="sm">
                    删除项目
                  </Button>
                }
              />
            </div>
          </Card>
        ))}
      </div>
      {preview ? (
        <Modal isOpen onOpenChange={(o) => !o && setPreview(null)}>
          <Modal.Backdrop>
            <Modal.Container>
              <Modal.Dialog className="sm:max-w-[640px]">
                <Modal.CloseTrigger />
                <Modal.Header>
                  <Modal.Heading>报告预览</Modal.Heading>
                </Modal.Header>
                <Modal.Body className="max-h-[60vh] overflow-y-auto">
                  {(preview.blocks || []).map((b, i) => (
                    <p key={i} className="mb-2 text-sm text-foreground">{b.text}</p>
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

function CreateProjectForm({onCreate}) {
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [scope, setScope] = useState("");
  const [error, setError] = useState("");
  return (
    <>
      <Button startContent={<IconPlus className="size-4" />} onPress={() => setOpen(true)}>
        新建项目
      </Button>
      <Modal isOpen={open} onOpenChange={setOpen}>
        <Modal.Backdrop>
          <Modal.Container>
            <Modal.Dialog>
              <Modal.CloseTrigger />
              <Modal.Header>
                <Modal.Heading>新建项目</Modal.Heading>
              </Modal.Header>
              <Modal.Body className="flex flex-col gap-4">
                <FormField label="项目名称" isRequired error={error}>
                  <Input value={name} onChange={setName} placeholder="如 年度渗透测试项目" />
                </FormField>
                <FormField label="项目描述">
                  <Input value={description} onChange={setDescription} placeholder="授权范围说明" />
                </FormField>
                <FormField label="目标范围（逗号分隔）">
                  <Input value={scope} onChange={setScope} placeholder="192.168.10.0/24, vpn.example.com" />
                </FormField>
              </Modal.Body>
              <Modal.Footer>
                <Button variant="secondary" onPress={() => setOpen(false)}>
                  取消创建
                </Button>
                <Button
                  onPress={() => {
                    if (!name) {
                      setError("项目名称不能为空");
                      return;
                    }
                    onCreate({name, description, scope: scope.split(",").map((s) => s.trim()).filter(Boolean)});
                    setOpen(false);
                  }}
                >
                  保存项目
                </Button>
              </Modal.Footer>
            </Modal.Dialog>
          </Modal.Container>
        </Modal.Backdrop>
      </Modal>
    </>
  );
}

/* ── 扫描任务 ──────────────────────────────────────────────────── */
const SCAN_STATUS = {
  running: {label: "进行中", color: "accent"},
  completed: {label: "已完成", color: "success"},
  completed_with_warnings: {label: "完成(有警告)", color: "warning"},
  failed: {label: "失败", color: "danger"},
  stopped: {label: "已停止", color: "warning"},
  interrupted: {label: "已中断", color: "warning"},
};

export function Scans({notify}) {
  const [items, setItems] = useState([]);
  const load = useCallback(async () => {
    try {
      setItems(await get("/api/scans"));
    } catch (e) {
      notify(e.message, "danger");
    }
  }, [notify]);
  useEffect(() => {
    load();
  }, [load]);
  return (
    <div className="flex flex-col gap-6">
      <PageHeader title="扫描任务" subtitle="扫描任务列表与执行状态" />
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
              <th className="p-2">跳过/警告</th>
            </tr>
          </thead>
          <tbody>
            {items.map((s) => {
              const st = SCAN_STATUS[s.status] || {label: s.status, color: "neutral"};
              return (
                <tr key={s.id} className="border-b border-border">
                  <td className="p-2 text-foreground">{s.target}</td>
                  <td className="p-2 text-muted-foreground">{s.profile_name}</td>
                  <td className="p-2 text-muted-foreground">{s.hosts?.length ?? 0}</td>
                  <td className="p-2 text-risk-critical">{s.vuln_ids?.length ?? 0}</td>
                  <td className="p-2 text-foreground">{s.risk_score ?? 0}</td>
                  <td className="p-2"><Chip color={st.color} size="sm" variant="flat">{st.label}</Chip></td>
                  <td className="p-2 text-muted-foreground">
                    {s.skipped_stages?.length ? `跳过 ${s.skipped_stages.length}` : "—"} / 警告 {s.warnings ?? 0}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </Card>
    </div>
  );
}

/* ── 漏洞管理 ──────────────────────────────────────────────────── */
export function Vulns({notify}) {
  const [items, setItems] = useState([]);
  const load = useCallback(async () => {
    try {
      const d = await get("/api/vulnerabilities");
      setItems(d?.data || []);
    } catch (e) {
      notify(e.message, "danger");
    }
  }, [notify]);
  useEffect(() => {
    load();
  }, [load]);

  const setStatus = async (id, status) => {
    try {
      await post(`/api/vulnerabilities/${id}/status`, {status});
      notify("漏洞状态已更新", "success");
      load();
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <PageHeader title="漏洞管理" subtitle="漏洞全量清单与状态流转" />
      <Card className="overflow-x-auto p-4">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-border text-left text-muted-foreground">
              <th className="p-2">名称</th>
              <th className="p-2">CVE</th>
              <th className="p-2">CVSS</th>
              <th className="p-2">严重度</th>
              <th className="p-2">主机</th>
              <th className="p-2">状态</th>
              <th className="p-2">操作</th>
            </tr>
          </thead>
          <tbody>
            {items.map((v) => (
              <tr key={v.id} className="border-b border-border">
                <td className="p-2 text-foreground">{v.name}</td>
                <td className="p-2"><Chip color="neutral" size="sm" variant="flat">{v.cve}</Chip></td>
                <td className="p-2 text-foreground">{v.cvss}</td>
                <td className="p-2"><SevChip severity={v.severity} /></td>
                <td className="p-2 text-muted-foreground">{v.host}</td>
                <td className="p-2"><Chip color="neutral" size="sm" variant="flat">{v.status}</Chip></td>
                <td className="p-2">
                  <Button size="sm" variant="secondary" onPress={() => setStatus(v.id, "confirmed")}>
                    确认漏洞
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

/* ── 攻击链 ──────────────────────────────────────────────────── */
export function Chains({notify}) {
  const [items, setItems] = useState([]);
  const load = useCallback(async () => {
    try {
      setItems(await get("/api/chains"));
    } catch (e) {
      notify(e.message, "danger");
    }
  }, [notify]);
  useEffect(() => {
    load();
  }, [load]);

  const createChain = async (name) => {
    try {
      await post("/api/chains", {name});
      notify("攻击链已创建", "success");
      load();
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <PageHeader title="攻击链" subtitle="漏洞到攻击路径的串联与推演" />
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {items.map((c) => (
          <Card key={c.id} className="flex flex-col gap-2 p-4">
            <div className="flex items-center justify-between">
              <p className="text-base font-semibold text-foreground">{c.name}</p>
              <SevChip severity={c.risk_level === "high" ? "high" : "medium"} />
            </div>
            <ol className="flex list-decimal flex-col gap-1 pl-5 text-sm text-muted-foreground">
              {(c.steps || []).map((st, i) => (
                <li key={i}>
                  {st.action} → {st.target}（{st.result}）
                </li>
              ))}
            </ol>
          </Card>
        ))}
      </div>
    </div>
  );
}

/* ── 资产管理 ──────────────────────────────────────────────────── */
export function Assets({notify}) {
  const [items, setItems] = useState([]);
  const [stats, setStats] = useState(null);
  const load = useCallback(async () => {
    try {
      const d = await get("/api/assets");
      setItems(d?.data || []);
      setStats(await get("/api/assets/stats"));
    } catch (e) {
      notify(e.message, "danger");
    }
  }, [notify]);
  useEffect(() => {
    load();
  }, [load]);

  const createAsset = async (d) => {
    try {
      await post("/api/assets", d);
      notify("资产已登记", "success");
      load();
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <PageHeader title="资产管理" subtitle={`资产台账 · 共 ${stats?.total ?? 0} 项`} />
      <Card className="overflow-x-auto p-4">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-border text-left text-muted-foreground">
              <th className="p-2">类型</th>
              <th className="p-2">值</th>
              <th className="p-2">属主</th>
              <th className="p-2">业务</th>
              <th className="p-2">风险</th>
              <th className="p-2">最近扫描</th>
            </tr>
          </thead>
          <tbody>
            {items.map((a) => (
              <tr key={a.id} className="border-b border-border">
                <td className="p-2"><Chip color="neutral" size="sm" variant="flat">{a.type}</Chip></td>
                <td className="p-2 text-foreground">{a.value}</td>
                <td className="p-2 text-muted-foreground">{a.owner}</td>
                <td className="p-2 text-muted-foreground">{a.business}</td>
                <td className="p-2"><SevChip severity={a.risk} /></td>
                <td className="p-2 text-muted-foreground">{a.last_scan || "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}

/* ── 组件管理 ──────────────────────────────────────────────────── */
export function Components({notify}) {
  const [items, setItems] = useState([]);
  const [stats, setStats] = useState(null);
  const load = useCallback(async () => {
    try {
      setItems(await get("/api/components"));
      setStats(await get("/api/components/stats"));
    } catch (e) {
      notify(e.message, "danger");
    }
  }, [notify]);
  useEffect(() => {
    load();
  }, [load]);

  const extract = async () => {
    try {
      await post("/api/components/extract", {});
      notify("组件提取完成", "success");
      load();
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="组件管理"
        subtitle={`服务指纹组件 · 共 ${stats?.total ?? 0} 项，其中带漏洞 ${stats?.with_vulns ?? 0} 项`}
        actions={
          <Button variant="secondary" startContent={<IconDownload className="size-4" />} onPress={extract}>
            提取组件
          </Button>
        }
      />
      <Card className="overflow-x-auto p-4">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-border text-left text-muted-foreground">
              <th className="p-2">名称</th>
              <th className="p-2">版本</th>
              <th className="p-2">主机</th>
              <th className="p-2">端口</th>
              <th className="p-2">关联漏洞</th>
            </tr>
          </thead>
          <tbody>
            {items.map((c) => (
              <tr key={c.id} className="border-b border-border">
                <td className="p-2 text-foreground">{c.name}</td>
                <td className="p-2 text-muted-foreground">{c.version || "—"}</td>
                <td className="p-2 text-muted-foreground">{c.host}</td>
                <td className="p-2 text-muted-foreground">{c.port}</td>
                <td className="p-2 text-risk-critical">{c.vuln_ids?.length ?? 0}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}

// 保持引用完整性
export {api as _apiRef};
