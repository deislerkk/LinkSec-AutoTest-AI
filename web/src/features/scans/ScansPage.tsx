import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Alert,
  Button,
  Input,
  ListBox,
  ProgressBar,
  Select,
  TextField,
  toast,
} from "@heroui/react";
import { CircleStop, Clock, Play, Target, Terminal } from "@gravity-ui/icons";

import {
  ConfirmDialog,
  EmptyState,
  ErrorState,
  LoadingBlock,
  Mono,
  PageContainer,
  PageHeader,
  Panel,
  SectionLabel,
  StatusChip,
  TagChip,
} from "@/components/ui";
import { useAuth } from "@/lib/auth";
import {
  api,
  ApiError,
  errorMessage,
  openScanStream,
  type ScanStreamEvent,
} from "@/lib/api";
import { fmtDateTime, fmtNumber } from "@/lib/format";
import { useAsyncData, usePolling } from "@/lib/hooks";
import { SCAN_PROFILE_LABEL } from "@/lib/labels";
import { useSettings } from "@/lib/settings";

interface ScanStage {
  id: string;
  name?: string;
  status: string;
  started_at?: string;
  finished_at?: string;
}

interface ScanLog {
  ts?: string;
  level?: string;
  message?: string;
}

interface ScanHost {
  ip?: string;
  hostname?: string;
  os?: string;
  ports?: unknown[];
}

export interface Scan {
  id: string;
  target: string;
  profile: string;
  profile_name?: string;
  status: string;
  progress?: number;
  stages?: ScanStage[];
  logs?: ScanLog[];
  hosts?: ScanHost[];
  vuln_ids?: string[];
  risk_score?: number;
  tools_used?: string[];
  skipped_stages?: string[];
  warnings?: number;
  started_at?: string;
  finished_at?: string;
}

const LOG_LEVEL_META: Record<string, { label: string; className: string }> = {
  info: { label: "INFO", className: "text-accent" },
  ok: { label: "OK", className: "text-success" },
  run: { label: "RUN", className: "text-accent" },
  warn: { label: "WARN", className: "text-warning" },
  err: { label: "ERR", className: "text-danger" },
};

function timeValue(value?: string | null): number {
  if (!value) return 0;
  const normalized = value.includes("T") ? value : value.replace(" ", "T");
  const time = new Date(normalized).getTime();
  return Number.isNaN(time) ? 0 : time;
}

function profileLabel(scan: Scan): string {
  return scan.profile_name || SCAN_PROFILE_LABEL[scan.profile] || scan.profile || "—";
}

/** 后端日志可能带 emoji 标记（✅/❌/⚠️），按设计规范在展示层去除。 */
function cleanLogMessage(message?: string): string {
  return (message ?? "").replace(/^[✅❌⚠️\ufe0f]+\s*/u, "");
}

function logMeta(level?: string) {
  const key = (level || "info").toLowerCase();
  return LOG_LEVEL_META[key] ?? { label: key.toUpperCase(), className: "text-muted" };
}

/** 写操作失败提示：202 统一按“已提交审批”处理（后端审批门控）。 */
function toastWriteFailure(error: unknown, fallback: string) {
  if (error instanceof ApiError && error.status === 202) {
    toast.info("已提交审批，等待管理员处理", { description: fallback });
    return;
  }
  toast.danger(fallback, { description: errorMessage(error) });
}

function LogStream({
  logs,
  emptyLabel,
  maxHeightClassName = "max-h-72",
}: {
  logs: ScanLog[];
  emptyLabel: string;
  maxHeightClassName?: string;
}) {
  const boxRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const box = boxRef.current;
    if (box) box.scrollTop = box.scrollHeight;
  }, [logs]);

  return (
    <div
      className={`overflow-y-auto rounded-lg border border-separator bg-default/40 p-3 font-mono text-xs leading-relaxed ${maxHeightClassName}`}
      ref={boxRef}
    >
      {logs.length === 0 ? (
        <p className="text-muted">{emptyLabel}</p>
      ) : (
        logs.map((log, index) => {
          const meta = logMeta(log.level);
          return (
            <div className="flex gap-2" key={`${log.ts ?? ""}-${index}`}>
              <span className="tabular shrink-0 text-muted">
                {(log.ts ?? "").slice(11, 19) || "--:--:--"}
              </span>
              <span className={`w-11 shrink-0 font-medium ${meta.className}`}>{meta.label}</span>
              <span className="min-w-0 break-words text-foreground">{cleanLogMessage(log.message)}</span>
            </div>
          );
        })
      )}
    </div>
  );
}

function ScanCard({
  scan,
  canWrite,
  onStop,
}: {
  scan: Scan;
  canWrite: boolean;
  onStop: (scan: Scan) => void;
}) {
  const previewLogs = (scan.logs ?? []).slice(-4);
  const running = scan.status === "running";

  return (
    <Panel
      actions={
        <div className="flex items-center gap-2">
          <StatusChip status={scan.status} />
          {running && canWrite ? (
            <Button
              className="text-danger"
              size="sm"
              variant="tertiary"
              onPress={() => onStop(scan)}
            >
              <CircleStop className="size-4" />
              停止
            </Button>
          ) : null}
        </div>
      }
      padded
      title={
        <span className="flex items-center gap-2">
          <span
            aria-hidden="true"
            className={
              running
                ? "size-1.5 shrink-0 rounded-full bg-accent"
                : "size-1.5 shrink-0 rounded-full bg-border"
            }
          />
          <span className="truncate">{scan.target}</span>
        </span>
      }
    >
      <div className="flex flex-col gap-3">
        <div>
          <div className="mb-1.5 flex items-center justify-between gap-3 text-xs text-muted">
            <span className="truncate">
              {profileLabel(scan)} · <Mono>{scan.id}</Mono>
            </span>
            <span className="tabular shrink-0 text-foreground">{scan.progress ?? 0}%</span>
          </div>
          <ProgressBar aria-label={`${scan.target} 扫描进度`} value={scan.progress ?? 0}>
            <ProgressBar.Track>
              <ProgressBar.Fill />
            </ProgressBar.Track>
          </ProgressBar>
        </div>

        <div className="grid grid-cols-3 gap-x-4 gap-y-1 text-xs text-muted">
          <span>
            主机 <span className="tabular text-foreground">{fmtNumber(scan.hosts?.length ?? 0)}</span>
          </span>
          <span>
            漏洞 <span className="tabular text-danger">{fmtNumber(scan.vuln_ids?.length ?? 0)}</span>
          </span>
          <span>
            风险 <span className="tabular text-foreground">{scan.risk_score ?? 0}</span>
          </span>
        </div>
        <p className="text-xs text-muted">
          开始 <span className="text-foreground">{fmtDateTime(scan.started_at)}</span>
        </p>

        {previewLogs.length > 0 ? (
          <div className="rounded-lg border border-separator bg-default/40 px-2.5 py-2 font-mono text-[11px] leading-relaxed">
            {previewLogs.map((log, index) => {
              const meta = logMeta(log.level);
              return (
                <div className="flex gap-2" key={`${log.ts ?? ""}-${index}`}>
                  <span className="tabular shrink-0 text-muted">
                    {(log.ts ?? "").slice(11, 19) || "--:--:--"}
                  </span>
                  <span className={`w-10 shrink-0 font-medium ${meta.className}`}>
                    {meta.label}
                  </span>
                  <span className="min-w-0 truncate text-foreground">{cleanLogMessage(log.message)}</span>
                </div>
              );
            })}
          </div>
        ) : null}
      </div>
    </Panel>
  );
}

export function ScansPage() {
  const { user } = useAuth();
  const { settings } = useSettings();
  const canWrite = user?.role === "admin" || user?.role === "operator";

  const [target, setTarget] = useState("");
  const [profile, setProfile] = useState(settings.default_profile || "full_pentest");
  const [starting, setStarting] = useState(false);
  const [liveScanId, setLiveScanId] = useState<string | null>(null);
  const [liveLogs, setLiveLogs] = useState<ScanLog[]>([]);
  const [liveState, setLiveState] = useState<"idle" | "streaming" | "error">("idle");
  const [stopTarget, setStopTarget] = useState<Scan | null>(null);
  const [stopping, setStopping] = useState(false);

  const { data, loading, error, reload } = useAsyncData<Scan[]>(() => api<Scan[]>("/scans"), []);

  const scans = useMemo(() => {
    const list = [...(data ?? [])];
    return list.sort((a, b) => {
      const rank = (scan: Scan) => (scan.status === "running" ? 0 : 1);
      const rankDiff = rank(a) - rank(b);
      if (rankDiff !== 0) return rankDiff;
      return timeValue(b.started_at) - timeValue(a.started_at);
    });
  }, [data]);

  const runningScans = useMemo(
    () => scans.filter((scan) => scan.status === "running"),
    [scans],
  );

  const liveScan = useMemo(() => {
    const matched = runningScans.find((scan) => scan.id === liveScanId);
    return matched ?? runningScans[0];
  }, [runningScans, liveScanId]);

  usePolling(
    () => {
      void reload(true);
    },
    3000,
    runningScans.length > 0,
  );

  useEffect(() => {
    if (!liveScan) {
      setLiveLogs([]);
      setLiveState("idle");
      return;
    }

    const scanId = liveScan.id;
    setLiveLogs([]);
    setLiveState("streaming");

    let closeStream: (() => void) | null = null;
    let finished = false;

    closeStream = openScanStream(scanId, {
      onLog: (event: ScanStreamEvent) => {
        setLiveLogs((previous) => [
          ...previous.slice(-499),
          {
            ts: event.ts,
            level: event.level,
            message: event.message ?? event.line ?? "",
          },
        ]);
      },
      onDone: () => {
        if (finished) return;
        finished = true;
        setLiveState("idle");
        toast.success("扫描已结束", {
          description: "任务状态与结果已刷新。",
        });
        void reload(true);
      },
      onError: (event) => {
        if (finished) return;
        finished = true;
        setLiveState("error");
        toast.danger("实时日志中断", {
          description: event?.error ?? "服务端返回错误",
        });
      },
      onNetworkError: () => {
        closeStream?.();
        setLiveState("error");
      },
    });

    return () => {
      finished = true;
      closeStream?.();
    };
  }, [liveScan?.id, reload]);

  const startScan = useCallback(async () => {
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
      toast.success(`扫描已启动：${trimmed}`, {
        description: "阶段进度与实时日志会自动更新。",
      });
      setTarget("");
      if (result?.scan_id) setLiveScanId(result.scan_id);
      await reload(true);
    } catch (err) {
      toastWriteFailure(err, "启动扫描失败");
    } finally {
      setStarting(false);
    }
  }, [profile, reload, target]);

  const confirmStop = useCallback(async () => {
    if (!stopTarget) return;
    setStopping(true);
    try {
      await api(`/scans/${stopTarget.id}/stop`, { method: "POST" });
      toast.success("已停止扫描", { description: stopTarget.target });
      setStopTarget(null);
      await reload(true);
    } catch (err) {
      toastWriteFailure(err, "停止扫描失败");
    } finally {
      setStopping(false);
    }
  }, [reload, stopTarget]);

  const isLoadingFirst = loading && !data;
  const isErrorFirst = Boolean(error) && !data;

  return (
    <PageContainer>
      <PageHeader
        actions={canWrite ? undefined : <TagChip tone="default">只读模式</TagChip>}
        description="创建和管理渗透测试扫描任务，实时跟踪阶段进度与工具日志"
        title="扫描任务"
      />

      <Panel
        description="对已授权目标发起扫描；扫描配置决定执行的阶段与工具链。"
        title="快速扫描"
      >
        {canWrite ? (
          <div className="flex flex-col gap-3 lg:flex-row lg:items-end">
            <TextField
              aria-label="扫描目标"
              className="flex-1"
              value={target}
              onChange={setTarget}
            >
              <Input id="scan-target-input" placeholder="IP / CIDR / 域名 / URL，例如 192.168.1.0/24" />
            </TextField>
            <Select
              aria-label="扫描配置"
              className="w-full lg:w-64"
              selectedKey={profile}
              onSelectionChange={(key) => setProfile(String(key))}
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
            <Button isDisabled={starting} variant="primary" onPress={() => void startScan()}>
              <Play className="size-4" />
              {starting ? "启动中…" : "启动扫描"}
            </Button>
          </div>
        ) : (
          <Alert status="warning">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Title>当前角色为观察员</Alert.Title>
              <Alert.Description>
                可查看扫描任务与实时日志，但无法启动或停止扫描。如需执行操作，请联系管理员调整角色。
              </Alert.Description>
            </Alert.Content>
          </Alert>
        )}
      </Panel>

      {isLoadingFirst ? (
        <Panel>
          <LoadingBlock label="正在加载扫描任务…" />
        </Panel>
      ) : isErrorFirst ? (
        <Panel>
          <ErrorState message={error} onRetry={() => void reload()} />
        </Panel>
      ) : (
        <>
          {liveScan ? (
            <Panel
              actions={
                <div className="flex items-center gap-2">
                  {runningScans.length > 1 ? (
                    <Select
                      aria-label="选择实时日志的扫描任务"
                      className="w-56"
                      selectedKey={liveScan.id}
                      onSelectionChange={(key) => setLiveScanId(String(key))}
                    >
                      <Select.Trigger>
                        <Select.Value />
                        <Select.Indicator />
                      </Select.Trigger>
                      <Select.Popover>
                        <ListBox>
                          {runningScans.map((scan) => (
                            <ListBox.Item id={scan.id} key={scan.id} textValue={scan.target}>
                              {scan.target}
                              <ListBox.ItemIndicator />
                            </ListBox.Item>
                          ))}
                        </ListBox>
                      </Select.Popover>
                    </Select>
                  ) : null}
                  <StatusChip status={liveScan.status} />
                  {liveState === "error" ? <TagChip tone="warning">连接中断</TagChip> : null}
                  {canWrite ? (
                    <Button
                      className="text-danger"
                      size="sm"
                      variant="tertiary"
                      onPress={() => setStopTarget(liveScan)}
                    >
                      <CircleStop className="size-4" />
                      停止
                    </Button>
                  ) : null}
                </div>
              }
              description={`${profileLabel(liveScan)} · ${liveScan.target}`}
              padded={false}
              title={
                <span className="flex items-center gap-2">
                  <Terminal className="size-4 text-accent" />
                  实时日志
                </span>
              }
            >
              <div className="px-4 py-3">
                <LogStream
                  emptyLabel="等待扫描输出…"
                  logs={liveLogs}
                  maxHeightClassName="max-h-64"
                />
                <p className="mt-2 text-xs text-muted">
                  日志通过 SSE 推送；扫描结束后连接自动关闭并刷新任务状态。
                </p>
              </div>
            </Panel>
          ) : null}

          {runningScans.length > 0 ? (
            <div className="flex flex-col gap-3">
              <SectionLabel>进行中</SectionLabel>
              <div className="grid gap-4 xl:grid-cols-2">
                {runningScans.map((scan) => (
                  <ScanCard canWrite={canWrite} key={scan.id} onStop={setStopTarget} scan={scan} />
                ))}
              </div>
            </div>
          ) : null}

          <div className="flex flex-col gap-3">
            <SectionLabel>{`全部任务（${scans.length}）`}</SectionLabel>
            {scans.length > 0 ? (
              <div className="grid gap-4 xl:grid-cols-2">
                {scans.map((scan) => (
                  <ScanCard canWrite={canWrite} key={scan.id} onStop={setStopTarget} scan={scan} />
                ))}
              </div>
            ) : (
              <Panel padded>
                <EmptyState
                  action={
                    canWrite ? (
                      <Button
                        size="sm"
                        variant="secondary"
                        onPress={() => {
                          document.getElementById("scan-target-input")?.focus();
                        }}
                      >
                        <Target className="size-4" />
                        在上方输入目标开始扫描
                      </Button>
                    ) : undefined
                  }
                  hint="填写目标并选择扫描配置后，任务会出现在这里；阶段进度与工具日志会实时更新。"
                  icon={<Clock className="size-5" />}
                  title="暂无扫描任务"
                />
              </Panel>
            )}
          </div>
        </>
      )}

      <ConfirmDialog
        confirmLabel="停止扫描"
        description={
          stopTarget
            ? `确认停止「${stopTarget.target}」的扫描任务？已执行的阶段与日志会保留，未执行阶段不会再运行。`
            : ""
        }
        isOpen={Boolean(stopTarget)}
        isPending={stopping}
        onConfirm={() => void confirmStop()}
        onOpenChange={(open) => {
          if (!open) setStopTarget(null);
        }}
        title="停止扫描任务"
        tone="danger"
      />
    </PageContainer>
  );
}
