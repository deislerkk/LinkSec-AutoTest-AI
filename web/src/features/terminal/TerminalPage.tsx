import { useEffect, useRef, useState } from "react";
import { Button, Input, TextField, toast } from "@heroui/react";
import { ArrowRotateLeft, Terminal, TriangleExclamation } from "@gravity-ui/icons";

import {
  ConfirmDialog,
  EmptyState,
  PageContainer,
  PageHeader,
  Panel,
} from "@/components/ui";
import { ApiError, api, errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { useSettings } from "@/lib/settings";
import { useShellData } from "@/lib/shell-data";

interface TerminalEntry {
  id: number;
  command: string;
  output: string;
  tone: "ok" | "error" | "pending" | "timeout";
  created_at: string;
}

interface TerminalResult {
  command?: string;
  output?: string;
  error?: string;
}

const COMMAND_TIMEOUT_MS = 30_000;

function nowTime(): string {
  return new Date().toLocaleTimeString("zh-CN", { hour12: false });
}

export function TerminalPage() {
  const { user } = useAuth();
  const { settings } = useSettings();
  const { refresh: refreshBadges } = useShellData();
  const disabled = !settings.terminal_enabled;
  const canWrite = user?.role !== "viewer";

  const [entries, setEntries] = useState<TerminalEntry[]>([]);
  const [command, setCommand] = useState("");
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [history, setHistory] = useState<string[]>([]);
  const [historyIndex, setHistoryIndex] = useState<number | null>(null);
  const outputRef = useRef<HTMLDivElement | null>(null);
  const sequence = useRef(0);

  useEffect(() => {
    const node = outputRef.current;
    if (node) node.scrollTop = node.scrollHeight;
  }, [entries, submitting]);

  const appendEntry = (entry: Omit<TerminalEntry, "id" | "created_at">) => {
    sequence.current += 1;
    setEntries((prev) => [
      ...prev,
      { ...entry, id: sequence.current, created_at: nowTime() },
    ]);
  };

  const runCommand = async (raw: string) => {
    const trimmed = raw.trim();
    if (!trimmed) {
      toast.warning("请输入要执行的命令");
      return;
    }
    setSubmitting(true);
    setHistory((prev) => (prev[prev.length - 1] === trimmed ? prev : [...prev, trimmed]));
    setHistoryIndex(null);

    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), COMMAND_TIMEOUT_MS);
    try {
      const result = await api<TerminalResult>("/terminal/exec", {
        method: "POST",
        body: { command: trimmed },
        signal: controller.signal,
      });
      const output = result?.output ?? "(无输出)";
      appendEntry({
        command: trimmed,
        output: result?.error ? `${output}\n[错误] ${result.error}` : output,
        tone: result?.error ? "error" : "ok",
      });
      setCommand("");
    } catch (err) {
      if (err instanceof ApiError && err.status === 202) {
        const payload = err.payload as { approval_id?: string } | null;
        appendEntry({
          command: trimmed,
          output: `【待审批】命令已提交，批准后自动执行，结果见审批中心（审批单 ${
            payload?.approval_id ?? "—"
          }）。`,
          tone: "pending",
        });
        toast.info("已提交审批", {
          description: "命令已提交审批，批准后自动执行。",
        });
        void refreshBadges();
      } else if (err instanceof DOMException && err.name === "AbortError") {
        appendEntry({
          command: trimmed,
          output: `命令执行超时（超过 ${COMMAND_TIMEOUT_MS / 1000} 秒，可能仍在服务器上运行）。`,
          tone: "timeout",
        });
        toast.warning("命令执行超时", {
          description: "请求已中止，但命令可能仍在服务器上运行，请谨慎重复执行。",
        });
      } else {
        appendEntry({
          command: trimmed,
          output: errorMessage(err),
          tone: "error",
        });
        toast.danger("执行失败", { description: errorMessage(err) });
      }
    } finally {
      window.clearTimeout(timer);
      setSubmitting(false);
    }
  };

  const confirmRun = async () => {
    const pending = command;
    setConfirmOpen(false);
    await runCommand(pending);
  };

  const recallHistory = (direction: -1 | 1) => {
    if (history.length === 0) return;
    if (direction === -1) {
      const next = historyIndex === null ? history.length - 1 : Math.max(0, historyIndex - 1);
      setHistoryIndex(next);
      setCommand(history[next] ?? "");
    } else if (historyIndex !== null) {
      const next = historyIndex + 1;
      if (next >= history.length) {
        setHistoryIndex(null);
        setCommand("");
      } else {
        setHistoryIndex(next);
        setCommand(history[next] ?? "");
      }
    }
  };

  if (disabled) {
    return (
      <PageContainer>
        <PageHeader description="在服务器上执行命令，便于运维与调试" title="终端" />
        <Panel padded>
          <EmptyState
            hint="终端默认收敛关闭，管理员可在系统设置中启用对应入口后使用。"
            icon={<Terminal className="size-5" />}
            title="功能已收敛"
          />
        </Panel>
      </PageContainer>
    );
  }

  return (
    <PageContainer>
      <PageHeader description="在服务器上执行命令，便于运维与调试" title="终端" />

      <div className="flex items-start gap-2 rounded-xl border border-warning/30 bg-warning/10 px-4 py-3 text-sm text-foreground">
        <TriangleExclamation className="mt-0.5 size-4 shrink-0 text-warning" />
        <div className="space-y-1">
          <p>命令将直接在后端服务器上执行，可能影响平台自身运行；请确认命令与影响范围。</p>
          <p className="text-muted">
            危险命令由后端拦截；审批模式开启时每次执行需管理员审批。
          </p>
        </div>
      </div>

      <Panel
        actions={
          <Button
            size="sm"
            variant="tertiary"
            onPress={() => {
              setEntries([]);
              setCommand("");
            }}
          >
            <ArrowRotateLeft className="size-4" />
            清空
          </Button>
        }
        padded={false}
        title={
          <span className="flex items-center gap-2">
            <Terminal className="size-4 text-accent" />
            LinkSec·AutoTest 终端
            <span className="text-xs font-normal text-muted">在服务器执行，勿执行敏感或破坏性操作</span>
          </span>
        }
      >
        <div
          className="h-[45vh] max-h-[420px] min-h-[240px] overflow-y-auto bg-[#1A2540] px-4 py-3 font-mono text-[13px] leading-[1.7] text-[#C8D8F0]"
          ref={outputRef}
        >
          {entries.length === 0 ? (
            <p className="text-[#60A0FF]">
              [LinkSec·AutoTest AI] 终端就绪 — 直接输入命令！Ctrl+L 清屏
            </p>
          ) : (
            <div className="space-y-2">
              {entries.map((entry) => (
                <div key={entry.id}>
                  <p className="break-all text-[#5EF0AE]">
                    <span className="text-[#4A6080]">{entry.created_at} </span>$ {entry.command}
                  </p>
                  <p
                    className={
                      entry.tone === "error"
                        ? "break-all whitespace-pre-wrap text-[#FF8A8A]"
                        : entry.tone === "pending"
                          ? "break-all whitespace-pre-wrap text-[#F5A524]"
                          : entry.tone === "timeout"
                            ? "break-all whitespace-pre-wrap text-[#F5A524]"
                            : "break-all whitespace-pre-wrap text-[#C8D8F0]"
                    }
                  >
                    {entry.output || "(无输出)"}
                  </p>
                </div>
              ))}
              {submitting ? <p className="text-[#4A6080]">执行中…</p> : null}
            </div>
          )}
        </div>
        <div className="flex items-center gap-2 border-t border-separator bg-default px-4 py-2.5">
          <span className="text-sm font-semibold text-success">$</span>
          <TextField
            aria-label="终端命令"
            className="flex-1"
            value={command}
            onChange={(value) => {
              setCommand(value);
              setHistoryIndex(null);
            }}
          >
            <Input
              disabled={!canWrite || submitting}
              placeholder="输入命令…"
              onKeyDown={(event) => {
                if (event.key === "Enter" && !event.nativeEvent.isComposing) {
                  event.preventDefault();
                  if (canWrite && !submitting) setConfirmOpen(true);
                } else if (event.key === "l" && event.ctrlKey) {
                  event.preventDefault();
                  setEntries([]);
                } else if (event.key === "ArrowUp") {
                  event.preventDefault();
                  recallHistory(-1);
                } else if (event.key === "ArrowDown") {
                  event.preventDefault();
                  recallHistory(1);
                }
              }}
            />
          </TextField>
          <Button
            isDisabled={!canWrite || submitting}
            size="sm"
            variant="primary"
            onPress={() => {
              if (!command.trim()) {
                toast.warning("请输入要执行的命令");
                return;
              }
              setConfirmOpen(true);
            }}
          >
            {submitting ? "执行中…" : "执行"}
          </Button>
        </div>
      </Panel>

      <p className="text-xs text-muted">
        提示：Enter 执行，Ctrl+L 清屏，↑/↓ 调出历史命令；命令超时时间 30 秒。
      </p>

      <ConfirmDialog
        confirmLabel="执行命令"
        description={
          <>
            命令：<span className="mono-value break-all">{command.trim() || "—"}</span>
            <br />
            该命令将直接在后端服务器执行。
            {settings.approval_mode
              ? "审批模式已开启：确认后提交管理员审批，不立即执行。"
              : "请确认命令与影响范围。"}
          </>
        }
        isOpen={confirmOpen}
        isPending={submitting}
        onConfirm={() => void confirmRun()}
        onOpenChange={setConfirmOpen}
        title="确认在服务器执行该命令？"
        tone="danger"
      />
    </PageContainer>
  );
}
