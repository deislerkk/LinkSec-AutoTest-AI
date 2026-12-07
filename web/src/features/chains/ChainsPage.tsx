import { useEffect, useMemo, useRef, useState } from "react";
import {
  Alert,
  Button,
  Input,
  ListBox,
  Select,
  TextField,
  toast,
} from "@heroui/react";
import { MagicWand, Play, Plus, Route, Sparkles, TrashBin } from "@gravity-ui/icons";
import { useNavigate } from "react-router-dom";

import {
  ConfirmDialog,
  EmptyState,
  ErrorState,
  LoadingBlock,
  ModalShell,
  Mono,
  OverflowMenu,
  PageContainer,
  PageHeader,
  Panel,
  SectionLabel,
  SeverityChip,
  TagChip,
} from "@/components/ui";
import { useAuth } from "@/lib/auth";
import { api, ApiError, errorMessage } from "@/lib/api";
import { fmtDateTime, fmtTime } from "@/lib/format";
import { useAsyncData } from "@/lib/hooks";
import { SCAN_STATUS_LABEL, SEVERITY_LABEL } from "@/lib/labels";

interface ChainStep {
  action?: string;
  target?: string;
  result?: string;
  timestamp?: string;
}

interface GraphNode {
  id: string;
  label?: string;
  kind?: string;
  target?: string;
  result?: string;
}

interface GraphEdge {
  from: string;
  to: string;
  kind?: string;
}

interface ChainGraph {
  nodes?: GraphNode[];
  edges?: GraphEdge[];
}

export interface Chain {
  id: string;
  name: string;
  project_id?: string;
  steps?: ChainStep[];
  status?: string;
  risk_level?: string;
  risk_score?: number;
  auto?: boolean;
  scan_id?: string;
  graph?: ChainGraph;
  evidence?: {
    tools_used?: string[];
    hosts?: number;
  };
  created_at?: string;
  updated_at?: string;
}

interface ScanOption {
  id: string;
  target: string;
  profile_name?: string;
  status: string;
  started_at?: string;
  finished_at?: string;
}

interface AutoBuildResult {
  id?: string;
  risk_score?: number;
  graph?: ChainGraph;
}

type StatusTone = "default" | "accent" | "success" | "warning" | "danger";

const CHAIN_STATUS_META: Record<string, { label: string; tone: StatusTone }> = {
  building: { label: "构建中", tone: "warning" },
  verified: { label: "已验证", tone: "success" },
  draft: { label: "草稿", tone: "default" },
};

const RISK_LEVELS = ["critical", "high", "medium", "low"] as const;

const KIND_META: Record<string, { label: string; stroke: string; text: string }> = {
  scan: { label: "扫描", stroke: "stroke-accent", text: "text-accent" },
  chain: { label: "攻击链", stroke: "stroke-accent", text: "text-accent" },
  step: { label: "步骤", stroke: "stroke-border-secondary", text: "text-muted" },
  host: { label: "主机", stroke: "stroke-border-secondary", text: "text-muted" },
  port: { label: "端口", stroke: "stroke-border-secondary", text: "text-muted" },
  service: { label: "服务", stroke: "stroke-accent", text: "text-accent" },
  vuln: { label: "漏洞", stroke: "stroke-warning", text: "text-warning" },
  exploit: { label: "利用", stroke: "stroke-danger", text: "text-danger" },
};

const NODE_WIDTH = 132;
const NODE_HEIGHT = 48;
const GAP_X = 64;
const GAP_Y = 26;
const PADDING = 20;

function timeValue(value?: string | null): number {
  if (!value) return 0;
  const normalized = value.includes("T") ? value : value.replace(" ", "T");
  const time = new Date(normalized).getTime();
  return Number.isNaN(time) ? 0 : time;
}

function chainStatusMeta(status?: string): { label: string; tone: StatusTone } {
  return CHAIN_STATUS_META[status ?? ""] ?? { label: status ?? "—", tone: "default" };
}

function riskLabel(level?: string): string {
  if (!level) return "未知";
  return SEVERITY_LABEL[level] ?? level;
}

function shorten(text: string | undefined, max: number): string {
  const value = (text ?? "").trim();
  if (!value) return "—";
  return value.length > max ? `${value.slice(0, max)}…` : value;
}

/** 写操作失败提示：202 统一按“已提交审批”处理（后端审批门控）。 */
function toastWriteFailure(error: unknown, fallback: string) {
  if (error instanceof ApiError && error.status === 202) {
    toast.info("已提交审批，等待管理员处理", { description: fallback });
    return;
  }
  toast.danger(fallback, { description: errorMessage(error) });
}

interface GraphLayout {
  nodes: GraphNode[];
  edges: GraphEdge[];
  positions: Map<string, { x: number; y: number }>;
  width: number;
  height: number;
}

/** 按边方向做分层布局：根节点在左，逐层向右展开；同层纵向居中。 */
function layoutGraph(graph: ChainGraph): GraphLayout {
  const nodes = graph.nodes ?? [];
  const edges = graph.edges ?? [];
  if (nodes.length === 0) {
    return { nodes, edges, positions: new Map(), width: 0, height: 0 };
  }

  const incoming = new Map<string, number>();
  for (const node of nodes) incoming.set(node.id, 0);
  for (const edge of edges) incoming.set(edge.to, (incoming.get(edge.to) ?? 0) + 1);

  const adjacency = new Map<string, string[]>();
  for (const edge of edges) {
    const list = adjacency.get(edge.from) ?? [];
    list.push(edge.to);
    adjacency.set(edge.from, list);
  }

  const levels = new Map<string, number>();
  const queue: string[] = [];
  for (const node of nodes) {
    if ((incoming.get(node.id) ?? 0) === 0) {
      levels.set(node.id, 0);
      queue.push(node.id);
    }
  }
  if (queue.length === 0) {
    levels.set(nodes[0].id, 0);
    queue.push(nodes[0].id);
  }
  while (queue.length > 0) {
    const current = queue.shift();
    if (!current) break;
    const level = levels.get(current) ?? 0;
    for (const next of adjacency.get(current) ?? []) {
      if (!levels.has(next)) {
        levels.set(next, level + 1);
        queue.push(next);
      }
    }
  }
  for (const node of nodes) {
    if (!levels.has(node.id)) levels.set(node.id, 0);
  }

  const byLevel = new Map<number, GraphNode[]>();
  for (const node of nodes) {
    const level = levels.get(node.id) ?? 0;
    const list = byLevel.get(level) ?? [];
    list.push(node);
    byLevel.set(level, list);
  }

  const levelKeys = Array.from(byLevel.keys()).sort((a, b) => a - b);
  const maxLevel = levelKeys[levelKeys.length - 1] ?? 0;
  const rows = Math.max(...levelKeys.map((level) => (byLevel.get(level) ?? []).length));
  const width = PADDING * 2 + (maxLevel + 1) * NODE_WIDTH + maxLevel * GAP_X;
  const height = PADDING * 2 + rows * NODE_HEIGHT + Math.max(0, rows - 1) * GAP_Y;

  const positions = new Map<string, { x: number; y: number }>();
  for (const level of levelKeys) {
    const group = byLevel.get(level) ?? [];
    const groupHeight = group.length * NODE_HEIGHT + Math.max(0, group.length - 1) * GAP_Y;
    const offsetY = (height - groupHeight) / 2;
    group.forEach((node, index) => {
      positions.set(node.id, {
        x: PADDING + level * (NODE_WIDTH + GAP_X),
        y: offsetY + index * (NODE_HEIGHT + GAP_Y),
      });
    });
  }

  return { nodes, edges, positions, width, height };
}

function ChainGraphSvg({ graph }: { graph: ChainGraph }) {
  const layout = useMemo(() => layoutGraph(graph), [graph]);

  if (layout.nodes.length === 0) {
    return (
      <EmptyState
        hint="自动构建的攻击链会从扫描证据生成节点；当前数据为空。"
        title="暂无图谱节点"
      />
    );
  }

  return (
    <div className="max-h-[52vh] overflow-auto rounded-lg border border-separator bg-default/30 p-2">
      <svg
        aria-label="攻击链图谱"
        height={layout.height}
        style={{ minWidth: layout.width }}
        viewBox={`0 0 ${layout.width} ${layout.height}`}
        width={layout.width}
      >
        <defs>
          <marker
            id="chain-graph-arrow"
            markerHeight="8"
            markerWidth="8"
            orient="auto"
            refX="7"
            refY="4"
            viewBox="0 0 8 8"
          >
            <path className="fill-border-secondary" d="M0,0 L8,4 L0,8 z" />
          </marker>
        </defs>
        {layout.edges.map((edge, index) => {
          const from = layout.positions.get(edge.from);
          const to = layout.positions.get(edge.to);
          if (!from || !to) return null;
          return (
            <line
              className="stroke-border-secondary"
              key={`${edge.from}-${edge.to}-${index}`}
              markerEnd="url(#chain-graph-arrow)"
              strokeWidth={1.5}
              x1={from.x + NODE_WIDTH}
              x2={to.x}
              y1={from.y + NODE_HEIGHT / 2}
              y2={to.y + NODE_HEIGHT / 2}
            />
          );
        })}
        {layout.nodes.map((node) => {
          const position = layout.positions.get(node.id);
          if (!position) return null;
          const meta =
            KIND_META[node.kind ?? ""] ?? { label: "节点", stroke: "stroke-border", text: "text-muted" };
          return (
            <g key={node.id}>
              <rect
                className={`fill-surface ${meta.stroke}`}
                height={NODE_HEIGHT}
                rx={8}
                strokeWidth={1.5}
                width={NODE_WIDTH}
                x={position.x}
                y={position.y}
              />
              <text className={`${meta.text} text-[10px]`} x={position.x + 10} y={position.y + 16}>
                {meta.label}
              </text>
              <text
                className="fill-foreground text-[10px]"
                x={position.x + 10}
                y={position.y + 31}
              >
                {shorten(node.label, 13)}
              </text>
              {node.target ? (
                <text className="fill-muted text-[9px]" x={position.x + 10} y={position.y + 42}>
                  {shorten(node.target, 16)}
                </text>
              ) : null}
            </g>
          );
        })}
      </svg>
    </div>
  );
}

export function ChainsPage() {
  const navigate = useNavigate();
  const { user } = useAuth();
  const canWrite = user?.role === "admin" || user?.role === "operator";

  const { data, loading, error, reload } = useAsyncData<Chain[]>(() => api<Chain[]>("/chains"), []);

  const chains = useMemo(() => {
    const list = [...(data ?? [])];
    return list.sort((a, b) => {
      const diff = timeValue(b.created_at) - timeValue(a.created_at);
      if (diff !== 0) return diff;
      return a.id.localeCompare(b.id);
    });
  }, [data]);

  // 图谱
  const [graphChain, setGraphChain] = useState<Chain | null>(null);
  const [graphData, setGraphData] = useState<ChainGraph | null>(null);
  const [graphLoading, setGraphLoading] = useState(false);
  const [graphError, setGraphError] = useState<string | null>(null);

  const openGraph = async (chain: Chain) => {
    setGraphChain(chain);
    setGraphData(null);
    setGraphError(null);
    setGraphLoading(true);
    try {
      const graph = await api<ChainGraph>(`/chains/${encodeURIComponent(chain.id)}/graph`);
      const nodes = graph?.nodes ?? [];
      if (nodes.length === 0) {
        setGraphError("图谱数据为空：该攻击链还没有可展示的节点。");
      } else {
        setGraphData(graph);
      }
    } catch (err) {
      setGraphError(errorMessage(err));
    } finally {
      setGraphLoading(false);
    }
  };

  // 回放
  const [replayChain, setReplayChain] = useState<Chain | null>(null);
  const [replayLines, setReplayLines] = useState<
    { time: string; action: string; result?: string }[]
  >([]);
  const [replaying, setReplaying] = useState(false);
  const replayTimer = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (replayTimer.current !== null) window.clearInterval(replayTimer.current);
    };
  }, []);

  const stopReplay = () => {
    if (replayTimer.current !== null) {
      window.clearInterval(replayTimer.current);
      replayTimer.current = null;
    }
    setReplaying(false);
  };

  const startReplay = (chain: Chain) => {
    const steps = chain.steps ?? [];
    if (steps.length === 0) {
      toast.warning("暂无步骤可回放", { description: "该攻击链还没有记录攻击步骤。" });
      return;
    }
    stopReplay();
    setReplayChain(chain);
    setReplayLines([]);
    setReplaying(true);
    let index = 0;
    replayTimer.current = window.setInterval(() => {
      const step = steps[index];
      if (!step) {
        stopReplay();
        return;
      }
      index += 1;
      setReplayLines((previous) => [
        ...previous,
        {
          time: step.timestamp ? fmtTime(step.timestamp) : "--:--:--",
          action: step.action || "（未命名步骤）",
          result: step.result,
        },
      ]);
    }, 700);
  };

  // 从扫描自动构建
  const [autoOpen, setAutoOpen] = useState(false);
  const [autoLoading, setAutoLoading] = useState(false);
  const [autoError, setAutoError] = useState<string | null>(null);
  const [completedScans, setCompletedScans] = useState<ScanOption[]>([]);
  const [autoScanId, setAutoScanId] = useState<string | null>(null);
  const [building, setBuilding] = useState(false);

  const openAutoBuild = async () => {
    setAutoOpen(true);
    setAutoLoading(true);
    setAutoError(null);
    setCompletedScans([]);
    setAutoScanId(null);
    try {
      const scans = await api<ScanOption[]>("/scans");
      const completed = scans
        .filter((scan) => scan.status === "completed" || scan.status === "completed_with_warnings")
        .sort((a, b) => timeValue(b.finished_at || b.started_at) - timeValue(a.finished_at || a.started_at));
      setCompletedScans(completed);
      setAutoScanId(completed[0]?.id ?? null);
    } catch (err) {
      setAutoError(errorMessage(err));
    } finally {
      setAutoLoading(false);
    }
  };

  const buildChain = async () => {
    if (!autoScanId) {
      toast.warning("请选择用于构建的扫描任务");
      return;
    }
    setBuilding(true);
    try {
      const result = await api<AutoBuildResult>("/chains/auto-build", {
        method: "POST",
        body: { scan_id: autoScanId },
      });
      const nodeCount = result?.graph?.nodes?.length ?? 0;
      const edgeCount = result?.graph?.edges?.length ?? 0;
      toast.success(`攻击链已构建：${nodeCount} 节点 / ${edgeCount} 边`, {
        description:
          typeof result?.risk_score === "number" ? `风险评分 ${result.risk_score}` : undefined,
      });
      setAutoOpen(false);
      await reload(true);
    } catch (err) {
      toastWriteFailure(err, "构建攻击链失败");
    } finally {
      setBuilding(false);
    }
  };

  // 新建攻击链
  const [newOpen, setNewOpen] = useState(false);
  const [chainName, setChainName] = useState("");
  const [chainRisk, setChainRisk] = useState("high");
  const [chainProjectId, setChainProjectId] = useState("");
  const [creating, setCreating] = useState(false);

  const createChain = async () => {
    const name = chainName.trim();
    if (!name) {
      toast.warning("名称不能为空");
      return;
    }
    setCreating(true);
    try {
      await api("/chains", {
        method: "POST",
        body: {
          name,
          risk_level: chainRisk,
          project_id: chainProjectId.trim() || null,
          steps: [],
        },
      });
      toast.success("攻击链已创建");
      setNewOpen(false);
      setChainName("");
      setChainRisk("high");
      setChainProjectId("");
      await reload(true);
    } catch (err) {
      toastWriteFailure(err, "创建失败");
    } finally {
      setCreating(false);
    }
  };

  // 删除
  const [deleteTarget, setDeleteTarget] = useState<Chain | null>(null);
  const [deleting, setDeleting] = useState(false);

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await api(`/chains/${encodeURIComponent(deleteTarget.id)}`, { method: "DELETE" });
      toast.success("已删除攻击链", { description: deleteTarget.name });
      setDeleteTarget(null);
      await reload(true);
    } catch (err) {
      toastWriteFailure(err, "删除攻击链失败");
    } finally {
      setDeleting(false);
    }
  };

  const analyzeChain = (chain: Chain) => {
    const prompt = `请分析攻击链「${chain.name}」（风险等级 ${riskLabel(chain.risk_level)}，共 ${
      (chain.steps ?? []).length
    } 个步骤），给出攻击路径解读、关键跳板与修复优先级建议`;
    navigate("/ai", { state: { prompt } });
  };

  const isLoadingFirst = loading && !data;

  return (
    <PageContainer>
      <PageHeader
        actions={
          canWrite ? (
            <>
              <Button variant="secondary" onPress={() => void openAutoBuild()}>
                <MagicWand className="size-4" />
                从扫描自动构建
              </Button>
              <Button variant="primary" onPress={() => setNewOpen(true)}>
                <Plus className="size-4" />
                新建攻击链
              </Button>
            </>
          ) : (
            <TagChip tone="default">只读模式</TagChip>
          )
        }
        description="构建和管理渗透攻击路径 · 支持基于真实扫描证据自动构建攻击链"
        title="攻击链"
      />

      {isLoadingFirst ? (
        <Panel>
          <LoadingBlock label="正在加载攻击链…" />
        </Panel>
      ) : error && !data ? (
        <Panel>
          <ErrorState message={error} onRetry={() => void reload()} />
        </Panel>
      ) : chains.length > 0 ? (
        <div className="flex flex-col gap-3">
          <SectionLabel>{`攻击链（${chains.length}）`}</SectionLabel>
          <div className="grid gap-4 xl:grid-cols-2">
            {chains.map((chain) => {
              const status = chainStatusMeta(chain.status);
              return (
                <Panel
                  actions={
                    <div className="flex items-center gap-1">
                      <Button size="sm" variant="tertiary" onPress={() => void openGraph(chain)}>
                        图谱
                      </Button>
                      <Button size="sm" variant="tertiary" onPress={() => startReplay(chain)}>
                        <Play className="size-4" />
                        回放
                      </Button>
                      {canWrite ? (
                        <OverflowMenu
                          actions={[
                            {
                              id: "ai",
                              label: "AI 分析",
                              icon: <Sparkles className="size-4" />,
                            },
                            {
                              id: "delete",
                              label: "删除",
                              danger: true,
                              icon: <TrashBin className="size-4" />,
                            },
                          ]}
                          onAction={(actionId) => {
                            if (actionId === "ai") analyzeChain(chain);
                            else setDeleteTarget(chain);
                          }}
                        />
                      ) : null}
                    </div>
                  }
                  key={chain.id}
                  padded
                  title={
                    <span className="flex items-center gap-2">
                      <Route className="size-4 shrink-0 text-accent" />
                      <span className="truncate">{chain.name}</span>
                    </span>
                  }
                >
                  <div className="flex flex-col gap-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityChip severity={chain.risk_level} />
                      <TagChip tone={status.tone}>{status.label}</TagChip>
                      {chain.auto ? <TagChip tone="accent">自动构建（基于扫描证据）</TagChip> : null}
                      {typeof chain.risk_score === "number" ? (
                        <TagChip tone="default">{`风险评分 ${chain.risk_score}`}</TagChip>
                      ) : null}
                    </div>
                    <div className="grid grid-cols-2 gap-x-4 gap-y-1 text-xs text-muted">
                      <span>
                        攻击步骤{" "}
                        <span className="tabular text-foreground">{(chain.steps ?? []).length}</span>
                      </span>
                      <span>
                        创建时间{" "}
                        <span className="text-foreground">{fmtDateTime(chain.created_at)}</span>
                      </span>
                      {chain.scan_id ? (
                        <span className="col-span-2 truncate">
                          来源扫描 <Mono>{chain.scan_id}</Mono>
                        </span>
                      ) : null}
                      {(chain.evidence?.tools_used ?? []).length > 0 ? (
                        <span className="col-span-2">
                          证据工具{" "}
                          <span className="text-foreground">
                            {(chain.evidence?.tools_used ?? []).join("、")}
                          </span>
                        </span>
                      ) : null}
                    </div>
                  </div>
                </Panel>
              );
            })}
          </div>
        </div>
      ) : (
        <Panel padded>
          <EmptyState
            action={
              canWrite ? (
                <Button size="sm" variant="primary" onPress={() => setNewOpen(true)}>
                  <Plus className="size-4" />
                  新建攻击链
                </Button>
              ) : undefined
            }
            hint="可以手动创建攻击链，或从已完成扫描的真实证据一键构建 DAG。"
            icon={<Route className="size-5" />}
            title="暂无攻击链记录"
          />
        </Panel>
      )}

      {/* 图谱 */}
      <ModalShell
        description={graphChain ? `节点来自真实扫描证据 · ${graphChain.name}` : undefined}
        footer={
          <Button variant="secondary" onPress={() => setGraphChain(null)}>
            关闭
          </Button>
        }
        isOpen={Boolean(graphChain)}
        onOpenChange={(open) => {
          if (!open) setGraphChain(null);
        }}
        size="lg"
        title={graphChain ? `攻击链图谱 — ${graphChain.name}` : "攻击链图谱"}
      >
        {graphLoading ? (
          <LoadingBlock label="正在加载图谱…" />
        ) : graphError ? (
          <ErrorState
            message={graphError}
            onRetry={() => (graphChain ? void openGraph(graphChain) : undefined)}
          />
        ) : graphData ? (
          <div className="flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-2">
              {Object.entries(KIND_META)
                .filter(([kind]) => (graphData.nodes ?? []).some((node) => node.kind === kind))
                .map(([kind, meta]) => (
                  <TagChip key={kind} tone="default">
                    {meta.label}
                  </TagChip>
                ))}
              <span className="text-xs text-muted">
                {`${(graphData.nodes ?? []).length} 个节点 · ${(graphData.edges ?? []).length} 条边`}
              </span>
            </div>
            <ChainGraphSvg graph={graphData} />
            <p className="text-xs text-muted">
              图谱由 steps 派生（scan → host → port → service → vuln → exploit）；节点颜色仅表达类型语义。
            </p>
          </div>
        ) : null}
      </ModalShell>

      {/* 步骤回放 */}
      <ModalShell
        description={replayChain ? `共 ${(replayChain.steps ?? []).length} 个步骤 · 每 700ms 播放一步` : undefined}
        footer={
          <div className="flex w-full items-center justify-between gap-2">
            <span className="text-xs text-muted">
              {replaying ? "回放中…" : replayLines.length > 0 ? "回放已结束" : "准备回放"}
            </span>
            <div className="flex items-center gap-2">
              <Button isDisabled={!replaying} size="sm" variant="secondary" onPress={stopReplay}>
                停止回放
              </Button>
              <Button
                variant="secondary"
                onPress={() => {
                  stopReplay();
                  setReplayChain(null);
                }}
              >
                关闭
              </Button>
            </div>
          </div>
        }
        isOpen={Boolean(replayChain)}
        onOpenChange={(open) => {
          if (!open) {
            stopReplay();
            setReplayChain(null);
          }
        }}
        size="lg"
        title={replayChain ? `步骤回放 — ${replayChain.name}` : "步骤回放"}
      >
        <div className="max-h-[52vh] overflow-y-auto rounded-lg border border-separator bg-default/40 p-3 font-mono text-xs leading-relaxed">
          {replayLines.length === 0 ? (
            <p className="text-muted">等待回放输出…</p>
          ) : (
            replayLines.map((line, index) => (
              <div key={index}>
                <div className="flex items-center gap-2">
                  <span className="tabular shrink-0 text-muted">[{line.time}]</span>
                  <Play className="size-3 shrink-0 text-accent" />
                  <span className="min-w-0 break-words text-foreground">{line.action}</span>
                </div>
                {line.result ? (
                  <div className="break-words pl-5 text-muted">{`↳ ${line.result}`}</div>
                ) : null}
              </div>
            ))
          )}
        </div>
      </ModalShell>

      {/* 从扫描自动构建 */}
      <ModalShell
        description="仅展示已完成（含完成有警告）的扫描"
        footer={
          <div className="flex w-full items-center justify-end gap-2">
            <Button variant="secondary" onPress={() => setAutoOpen(false)}>
              取消构建
            </Button>
            <Button
              isDisabled={building || autoLoading || !autoScanId}
              variant="primary"
              onPress={() => void buildChain()}
            >
              {building ? "构建中…" : "构建攻击链"}
            </Button>
          </div>
        }
        isOpen={autoOpen}
        onOpenChange={setAutoOpen}
        size="md"
        title="从扫描自动构建攻击链"
      >
        {autoLoading ? (
          <LoadingBlock label="正在读取已完成扫描…" />
        ) : autoError ? (
          <ErrorState message={autoError} onRetry={() => void openAutoBuild()} />
        ) : completedScans.length === 0 ? (
          <EmptyState
            hint="自动构建需真实工具执行证据：请先完成一次扫描，且扫描中至少有一个工具实际执行。"
            title="暂无已完成扫描"
          />
        ) : (
          <div className="flex flex-col gap-3">
            <Select
              aria-label="选择扫描任务"
              selectedKey={autoScanId}
              onSelectionChange={(key) => setAutoScanId(String(key))}
            >
              <Select.Trigger>
                <Select.Value />
                <Select.Indicator />
              </Select.Trigger>
              <Select.Popover>
                <ListBox>
                  {completedScans.map((scan) => {
                    const label = `${scan.target} · ${scan.profile_name ?? "扫描"} · ${
                      SCAN_STATUS_LABEL[scan.status] ?? scan.status
                    }${scan.status === "completed_with_warnings" ? "（有警告）" : ""}`;
                    return (
                      <ListBox.Item id={scan.id} key={scan.id} textValue={label}>
                        {label}
                        <ListBox.ItemIndicator />
                      </ListBox.Item>
                    );
                  })}
                </ListBox>
              </Select.Popover>
            </Select>
            <Alert status="warning">
              <Alert.Indicator />
              <Alert.Content>
                <Alert.Title>构建器基于真实证据</Alert.Title>
                <Alert.Description>
                  仅使用工具执行记录、主机、端口、服务与漏洞生成 DAG 攻击链；无任何工具实际执行的扫描会被后端拒绝（防幻觉门控）。
                </Alert.Description>
              </Alert.Content>
            </Alert>
          </div>
        )}
      </ModalShell>

      {/* 新建攻击链 */}
      <ModalShell
        footer={
          <div className="flex w-full items-center justify-end gap-2">
            <Button variant="secondary" onPress={() => setNewOpen(false)}>
              取消
            </Button>
            <Button isDisabled={creating} variant="primary" onPress={() => void createChain()}>
              {creating ? "创建中…" : "创建"}
            </Button>
          </div>
        }
        isOpen={newOpen}
        onOpenChange={setNewOpen}
        size="md"
        title="新建攻击链"
      >
        <div className="flex flex-col gap-4">
          <TextField aria-label="攻击链名称" value={chainName} onChange={setChainName}>
            <Input placeholder="如：内网横向移动路径" />
          </TextField>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5">
              <span className="text-xs font-medium text-muted">风险等级</span>
              <Select
                aria-label="风险等级"
                selectedKey={chainRisk}
                onSelectionChange={(key) => setChainRisk(String(key))}
              >
                <Select.Trigger>
                  <Select.Value />
                  <Select.Indicator />
                </Select.Trigger>
                <Select.Popover>
                  <ListBox>
                    {RISK_LEVELS.map((level) => (
                      <ListBox.Item id={level} key={level} textValue={riskLabel(level)}>
                        {riskLabel(level)}
                        <ListBox.ItemIndicator />
                      </ListBox.Item>
                    ))}
                  </ListBox>
                </Select.Popover>
              </Select>
            </div>
            <div className="flex flex-col gap-1.5">
              <span className="text-xs font-medium text-muted">关联项目 ID（可选）</span>
              <TextField aria-label="关联项目 ID" value={chainProjectId} onChange={setChainProjectId}>
                <Input placeholder="项目 ID" />
              </TextField>
            </div>
          </div>
          <p className="text-xs text-muted">
            新建的攻击链初始状态为「构建中」，步骤可通过自动构建或后续接口补充。
          </p>
        </div>
      </ModalShell>

      <ConfirmDialog
        confirmLabel="删除攻击链"
        description={
          deleteTarget
            ? `确认删除「${deleteTarget.name}」？删除后不可恢复，关联步骤与图谱会一并移除。`
            : ""
        }
        isOpen={Boolean(deleteTarget)}
        isPending={deleting}
        onConfirm={() => void confirmDelete()}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title="删除攻击链"
        tone="danger"
      />
    </PageContainer>
  );
}
