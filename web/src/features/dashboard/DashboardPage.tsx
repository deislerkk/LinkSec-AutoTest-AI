import { useMemo, useState } from "react";
import {
  Button,
  Input,
  ListBox,
  ProgressBar,
  Select,
  TextField,
  toast,
} from "@heroui/react";
import {
  ArrowRight,
  Bug,
  CircleCheck,
  Clock,
  Cube,
  FolderOpen,
  Play,
  Sparkles,
  Target,
} from "@gravity-ui/icons";
import { useNavigate } from "react-router-dom";

import {
  DataTable,
  EmptyState,
  PageContainer,
  PageHeader,
  Panel,
  SeverityChip,
  StatCard,
  TagChip,
  Toolbar,
} from "@/components/ui";
import { api, apiSilent, errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { fmtDateTime, fmtNumber } from "@/lib/format";
import { useAsyncData } from "@/lib/hooks";
import { SCAN_PROFILE_LABEL, STAGE_LABEL, VULN_STATUS_LABEL } from "@/lib/labels";
import { useSettings } from "@/lib/settings";
import { useShellData } from "@/lib/shell-data";

interface ScanStage {
  id: string;
  name: string;
  status: string;
  started_at?: string;
  finished_at?: string;
}

export interface Scan {
  id: string;
  target: string;
  profile: string;
  profile_name?: string;
  status: string;
  progress: number;
  stages?: ScanStage[];
  risk_score?: number;
  started_at?: string;
  finished_at?: string;
  vuln_ids?: string[];
}

export interface Vuln {
  id: string;
  name: string;
  severity: string;
  host: string;
  cve?: string;
  cvss?: number;
  status?: string;
  created_at?: string;
}

interface DashboardSummary {
  by_severity?: Record<string, number>;
  total_vulns?: number;
  total_scans?: number;
  running_scans?: number;
  tools_available?: number;
}

interface ComponentStats {
  total?: number;
  hosts_covered?: number;
}

interface DashboardBundle {
  dashboard: DashboardSummary | null;
  scans: Scan[];
  vulns: Vuln[];
  compStats: ComponentStats | null;
}

const STAGES = ["discovery", "port_scan", "service_enum", "vuln_scan", "web_scan", "ai_analysis", "report"];

function riskLabel(score: number): string {
  if (score >= 7) return "高风险";
  if (score >= 4) return "中风险";
  return "低风险";
}

const FINISHED_SCAN = ["completed", "completed_with_warnings", "stopped", "failed", "interrupted"];

function stageState(scan: Scan | undefined, stageId: string): "done" | "running" | "queued" {
  const stage = scan?.stages?.find((item) => item.id === stageId);
  if (!stage) return "queued";
  const finished = Boolean(scan?.status && FINISHED_SCAN.includes(scan.status));
  if (stage.status === "done" || stage.status === "completed") return "done";
  if (stage.status === "running") return finished ? "done" : "running";
  return finished ? "done" : "queued";
}

function StageRow({ scan, stageId }: { scan: Scan | undefined; stageId: string }) {
  const stage = scan?.stages?.find((item) => item.id === stageId);
  const status = stageState(scan, stageId);

  return (
    <li className="flex items-center gap-3 py-2">
      <span className="flex size-5 shrink-0 items-center justify-center">
        {status === "done" ? (
          <CircleCheck className="size-4 text-success" />
        ) : status === "running" ? (
          <span
            aria-hidden="true"
            className="size-3.5 animate-spin rounded-full border-2 border-border border-t-accent"
          />
        ) : (
          <Clock className="size-4 text-muted" />
        )}
      </span>
      <span className="flex-1 text-sm text-foreground">{STAGE_LABEL[stageId] ?? stage?.name ?? stageId}</span>
      <span className="text-xs text-muted">
        {status === "done" ? "已完成" : status === "running" ? "运行中…" : "排队中"}
      </span>
    </li>
  );
}

export function DashboardPage() {
  const navigate = useNavigate();
  const { user } = useAuth();
  const canWrite = user?.role === "admin" || user?.role === "operator";
  const { settings } = useSettings();
  const { badges } = useShellData();
  const [target, setTarget] = useState("");
  const [profile, setProfile] = useState(settings.default_profile || "full_pentest");
  const [starting, setStarting] = useState(false);

  const { data, loading, error, reload } = useAsyncData<DashboardBundle>(async () => {
    const [dashboard, scans, vulns, compStats] = await Promise.all([
      apiSilent<DashboardSummary>("/dashboard"),
      api<Scan[]>("/scans"),
      api<{ data?: Vuln[] }>("/vulnerabilities", { query: { per_page: 100 } }),
      apiSilent<ComponentStats>("/components/stats"),
    ]);
    return { dashboard, scans, vulns: [...(vulns.data ?? [])].sort((a, b) => (b.cvss ?? 0) - (a.cvss ?? 0)), compStats };
  }, []);

  const activeScan = useMemo(() => {
    const scans = data?.scans ?? [];
    return scans.find((scan) => scan.status === "running") ?? scans[0];
  }, [data]);

  const riskScore = activeScan?.risk_score ?? 0;
  const severity = data?.dashboard?.by_severity ?? {};
  const critical = severity.critical ?? 0;
  const high = severity.high ?? 0;
  const medium = severity.medium ?? 0;
  const totalVulns = data?.dashboard?.total_vulns ?? data?.vulns.length ?? 0;
  const totalScans = data?.dashboard?.total_scans ?? data?.scans.length ?? 0;
  const runningScans = data?.dashboard?.running_scans ?? 0;
  const topVuln = data?.vulns?.[0];

  const startQuickScan = async () => {
    const trimmed = target.trim();
    if (!trimmed) {
      toast.warning("请输入扫描目标（IP / CIDR / 域名 / URL）");
      return;
    }
    setStarting(true);
    try {
      const result = await api<{ scan_id?: string }>("/scans", {
        method: "POST",
        body: { target: trimmed, profile },
      });
      toast.success(result?.scan_id ? `扫描已启动：${trimmed}` : "扫描任务已提交", {
        description: "可在扫描任务页查看实时日志与阶段进度。",
      });
      setTarget("");
      void reload(true);
      navigate("/scans");
    } catch (err) {
      toast.danger("启动扫描失败", { description: errorMessage(err) });
    } finally {
      setStarting(false);
    }
  };

  const analysisLines = totalVulns
    ? [
        `检测到 ${critical} 个严重漏洞、${high} 个高危漏洞，最高 CVSS ${topVuln?.cvss ?? "—"}。`,
        topVuln ? `首要风险：${topVuln.host || "—"}（${topVuln.name || "—"}）。` : "",
        "建议优先处置严重与高危项，再评估内网横向路径。",
      ]
    : (data?.scans.length ?? 0) > 0
      ? [
          `最近完成 ${data?.scans.length ?? 0} 次扫描，当前漏洞台账为空。`,
          "建议复核扫描配置与目标范围，或在扫描历史中检查跳过的阶段与警告。",
        ]
      : ["暂无扫描数据。", "启动首次扫描后，这里会根据漏洞台账生成态势摘要。"];

  const vulnColumns = [
    {
      id: "severity",
      header: "风险等级",
      cell: (row: Vuln) => <SeverityChip severity={row.severity} />,
    },
    {
      id: "name",
      header: "漏洞名称",
      isRowHeader: true,
      cell: (row: Vuln) => <span className="text-sm font-medium text-foreground">{row.name || "—"}</span>,
    },
    {
      id: "host",
      header: "主机 / 服务",
      cell: (row: Vuln) => <span className="mono-value text-muted">{row.host || "—"}</span>,
    },
    {
      id: "cve",
      header: "CVE",
      cell: (row: Vuln) => <span className="mono-value">{row.cve || "—"}</span>,
    },
    {
      id: "cvss",
      header: "CVSS",
      cell: (row: Vuln) => <span className="tabular text-sm">{row.cvss ?? "—"}</span>,
    },
    {
      id: "status",
      header: "状态",
      cell: (row: Vuln) => (
        <TagChip tone={row.status === "exploit_confirmed" ? "danger" : row.status === "unpatched" ? "warning" : "default"}>
          {VULN_STATUS_LABEL[row.status ?? ""] ?? row.status ?? "—"}
        </TagChip>
      ),
    },
  ];

  return (
    <PageContainer>
      <PageHeader
        actions={
          <>
            <Button variant="secondary" onPress={() => navigate("/history")}>
              扫描历史
            </Button>
            {canWrite ? (
              <Button variant="secondary" onPress={() => navigate("/scans")}>
                <Play className="size-4" />
                新建扫描
              </Button>
            ) : null}
          </>
        }
        description="LinkSec·AutoTest AI — 实时安全态势与最近发现"
        title="安全总览"
      />

      <Panel
        description={
          canWrite
            ? "直接对授权目标发起一次扫描，或前往扫描任务页配置完整参数。"
            : "观察员角色仅可查看态势；发起扫描需要操作员或管理员权限。"
        }
        padded
        title="快速扫描"
      >
        {!canWrite ? (
          <p className="text-sm text-muted">当前为只读视角，输入目标与启动扫描已隐藏。</p>
        ) : (
        <div className="flex flex-col gap-3 lg:flex-row lg:items-end">
          <TextField aria-label="扫描目标" className="flex-1" value={target} onChange={setTarget}>
            <Input placeholder="IP / CIDR / 域名 / URL，例如 192.168.1.0/24" />
          </TextField>
          <Select
            aria-label="扫描配置"
            className="w-full lg:w-64"
            value={profile}
            onChange={(value) => setProfile(String(value))}
          >
            <Select.Trigger>
              <Select.Value />
              <Select.Indicator />
            </Select.Trigger>
            <Select.Popover>
              <ListBox>
                {Object.entries(SCAN_PROFILE_LABEL).map(([key, label]) => (
                  <ListBox.Item id={key} key={key} textValue={label}>
                    {label}
                    <ListBox.ItemIndicator />
                  </ListBox.Item>
                ))}
              </ListBox>
            </Select.Popover>
          </Select>
          <Button isDisabled={starting} variant="primary" onPress={() => void startQuickScan()}>
            <Target className="size-4" />
            {starting ? "启动中…" : "启动扫描"}
          </Button>
        </div>
        )}
      </Panel>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
        <StatCard hint="需立即修复" label="严重漏洞" tone="danger" value={fmtNumber(critical)} icon={<Bug />} />
        <StatCard hint="本周内修复" label="高危漏洞" tone="warning" value={fmtNumber(high)} icon={<Bug />} />
        <StatCard hint={`${runningScans} 进行中`} label="扫描任务" tone="accent" value={fmtNumber(totalScans)} icon={<Target />} />
        <StatCard hint={`${fmtNumber(totalVulns)} 个漏洞登记`} label="漏洞总数" value={fmtNumber(totalVulns)} icon={<Bug />} />
        <StatCard
          hint={`${fmtNumber(data?.compStats?.hosts_covered ?? 0)} 个主机实例`}
          label="组件"
          value={fmtNumber(badges.components)}
          icon={<Cube />}
        />
        <StatCard hint="进行中的项目空间" label="项目" value={fmtNumber(badges.projects)} icon={<FolderOpen />} />
      </div>

      <div className="grid gap-4 xl:grid-cols-[1.35fr_0.9fr_1.15fr]">
        <Panel
          actions={
            <Button size="sm" variant="tertiary" onPress={() => navigate("/scans")}>
              查看任务
            </Button>
          }
          padded={false}
          title={
            <span className="flex items-center gap-2">
              <span
                aria-hidden="true"
                className={
                  activeScan?.status === "running"
                    ? "size-1.5 rounded-full bg-accent"
                    : activeScan
                      ? "size-1.5 rounded-full bg-success"
                      : "size-1.5 rounded-full bg-border"
                }
              />
              {activeScan
                ? activeScan.status === "running"
                  ? `扫描中 — ${activeScan.target}`
                  : `最近扫描 — ${activeScan.target}`
                : "扫描阶段"}
            </span>
          }
        >
          {activeScan ? (
            <div className="px-4 pb-3 pt-3.5">
              <div className="mb-1.5 flex items-center justify-between text-xs text-muted">
                <span>总体进度</span>
                <span className="tabular text-foreground">{activeScan.progress ?? 0}%</span>
              </div>
              <ProgressBar aria-label="扫描进度" value={activeScan.progress ?? 0}>
                <ProgressBar.Track>
                  <ProgressBar.Fill />
                </ProgressBar.Track>
              </ProgressBar>
              <ul className="mt-2 divide-y divide-separator">
                {STAGES.map((stageId) => (
                  <StageRow key={stageId} scan={activeScan} stageId={stageId} />
                ))}
              </ul>
            </div>
          ) : (
            <EmptyState
              action={
                <Button size="sm" variant="secondary" onPress={() => navigate("/scans")}>
                  新建扫描
                </Button>
              }
              hint="启动扫描后，这里会展示七个执行阶段的实时状态。"
              title="暂无活跃扫描"
            />
          )}
        </Panel>

        <Panel padded title="风险评分">
          <div className="flex flex-col items-center text-center">
            <p className="tabular text-4xl font-semibold leading-none text-foreground">{riskScore.toFixed(1)}</p>
            <p className="mt-2 text-sm text-muted">{riskLabel(riskScore)}</p>
            <ProgressBar aria-label="风险评分" className="mt-4 w-full" value={riskScore} maxValue={10}>
              <ProgressBar.Track>
                <ProgressBar.Fill />
              </ProgressBar.Track>
            </ProgressBar>
            <div className="mt-1 flex w-full justify-between text-[11px] text-muted">
              <span>0</span>
              <span>5</span>
              <span>10</span>
            </div>
            <div className="mt-4 grid w-full grid-cols-2 gap-2">
              <div className="rounded-lg border border-separator bg-default/50 px-3 py-2 text-left">
                <p className="text-[11px] text-muted">最高 CVSS</p>
                <p className="tabular mt-0.5 text-lg font-semibold text-danger">{topVuln?.cvss ?? "—"}</p>
              </div>
              <div className="rounded-lg border border-separator bg-default/50 px-3 py-2 text-left">
                <p className="text-[11px] text-muted">中危以上</p>
                <p className="tabular mt-0.5 text-lg font-semibold text-warning">
                  {fmtNumber(critical + high + medium)}
                </p>
              </div>
            </div>
          </div>
        </Panel>

        <Panel
          actions={<TagChip tone="default">规则摘要</TagChip>}
          padded
          title={
            <span className="flex items-center gap-2">
              <Sparkles className="size-4 text-accent" />
              智能分析
            </span>
          }
        >
          <div className="flex flex-col gap-3">
            <div className="space-y-1.5 rounded-lg border border-separator bg-default/40 px-3 py-2.5">
              {analysisLines.filter(Boolean).map((line) => (
                <p className="text-sm leading-relaxed text-foreground" key={line}>
                  {line}
                </p>
              ))}
            </div>
            <Toolbar>
              {["漏洞解析", "利用链分析", "修复建议", "横向路径"].map((label) => (
                <Button
                  key={label}
                  onPress={() => navigate("/ai", { state: { prompt: label } })}
                  size="sm"
                  variant="tertiary"
                >
                  {label}
                  <ArrowRight className="size-3.5" />
                </Button>
              ))}
            </Toolbar>
            <p className="text-xs text-muted">需要完整 AI 结论时，请在「AI 分析」页发起会话。</p>
          </div>
        </Panel>
      </div>

      <Panel
        actions={
          <Button size="sm" variant="tertiary" onPress={() => navigate("/vulns")}>
            查看全部
            <ArrowRight className="size-3.5" />
          </Button>
        }
        padded={false}
        title="漏洞发现清单"
        description={loading ? "正在同步…" : `最近 ${Math.min(data?.vulns.length ?? 0, 6)} 条发现 · 共 ${fmtNumber(totalVulns)} 条`}
      >
        <DataTable
          ariaLabel="最近的漏洞发现"
          columns={vulnColumns}
          empty={{
            icon: <Bug className="size-5" />,
            title: "暂无漏洞数据",
            hint: "完成一次扫描后，这里会列出最新的风险发现。",
            action: (
              <Button size="sm" variant="secondary" onPress={() => navigate("/scans")}>
                新建扫描
              </Button>
            ),
          }}
          error={error}
          isLoading={loading}
          rows={data?.vulns.slice(0, 6) ?? []}
          getRowId={(row) => row.id}
          onRetry={() => void reload()}
        />
      </Panel>

      <p className="text-center text-xs text-muted">
        数据同步时间 {fmtDateTime(new Date().toISOString())} · 自动每 15 秒刷新全局态势
        {topVuln?.status ? ` · 最高风险状态：${VULN_STATUS_LABEL[topVuln.status] ?? topVuln.status}` : ""}
      </p>
    </PageContainer>
  );
}
