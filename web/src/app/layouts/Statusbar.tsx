import { useEffect, useState } from "react";

import { cn } from "@/lib/cn";
import { useSettings } from "@/lib/settings";
import { useShellData } from "@/lib/shell-data";

function Clock() {
  const [now, setNow] = useState(() => new Date());

  useEffect(() => {
    const timer = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  return (
    <span className="tabular ml-auto text-muted">
      {now.toLocaleTimeString("zh-CN", { hour12: false })}
    </span>
  );
}

/** 底部状态条：全局态势的常驻读数。 */
export function Statusbar() {
  const { badges, online } = useShellData();
  const { settings } = useSettings();

  const items: { label: string; value: string | number }[] = [
    { label: "AI 引擎", value: online === null ? "检测中" : online ? "运行中" : "离线" },
    { label: "漏洞", value: badges.totalVulns },
    { label: "扫描", value: `${badges.runningScans} 进行中` },
    { label: "组件", value: badges.components },
  ];

  if (settings.c2_enabled) items.push({ label: "C2", value: badges.c2 });
  if (settings.webshell_enabled) items.push({ label: "WebShell", value: badges.webshells });
  if (settings.approval_mode) items.push({ label: "待审批", value: badges.pendingApprovals });

  return (
    <footer className="flex h-8 shrink-0 items-center gap-4 overflow-hidden border-t border-separator bg-surface px-4 text-[11px] text-muted">
      <span className="flex shrink-0 items-center gap-1.5">
        <span
          aria-hidden="true"
          className={cn(
            "size-1.5 rounded-full",
            online === null ? "bg-border" : online ? "bg-success" : "bg-danger",
          )}
        />
        LinkSec·AutoTest AI
      </span>
      {items.map((item) => (
        <span className="shrink-0" key={item.label}>
          {item.label}：<span className="text-foreground">{item.value}</span>
        </span>
      ))}
      <Clock />
    </footer>
  );
}
