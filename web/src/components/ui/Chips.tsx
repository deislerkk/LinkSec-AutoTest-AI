import type { ReactNode } from "react";
import { Chip } from "@heroui/react";

import { cn } from "@/lib/cn";
import {
  APPROVAL_STATUS_LABEL,
  ROLE_LABEL,
  SCAN_STATUS_LABEL,
  SEVERITY_LABEL,
  TASK_STATUS_LABEL,
  VULN_FLOW_LABEL,
} from "@/lib/labels";

type ChipColor = "accent" | "default" | "success" | "warning" | "danger";

const SEVERITY_COLOR: Record<string, ChipColor> = {
  critical: "danger",
  high: "warning",
  medium: "accent",
  low: "default",
  info: "success",
};

export function SeverityChip({
  severity,
  className,
}: {
  severity?: string | null;
  className?: string;
}) {
  const key = severity ?? "";
  return (
    <Chip className={cn("text-xs font-medium", className)} color={SEVERITY_COLOR[key] ?? "default"} size="sm" variant="soft">
      {SEVERITY_LABEL[key] ?? key ?? "—"}
    </Chip>
  );
}

const SCAN_STATUS_COLOR: Record<string, ChipColor> = {
  running: "accent",
  pending: "warning",
  completed: "success",
  completed_with_warnings: "warning",
  stopped: "default",
  interrupted: "warning",
  error: "danger",
  failed: "danger",
  active: "success",
  offline: "default",
};

interface StatusChipProps {
  status?: string | null;
  label?: ReactNode;
  className?: string;
}

/** 统一状态徽标：颜色仅用于表达运行/成功/警告/失败语义。 */
export function StatusChip({ status, label, className }: StatusChipProps) {
  const key = status ?? "";
  const text =
    label ??
    SCAN_STATUS_LABEL[key] ??
    TASK_STATUS_LABEL[key] ??
    APPROVAL_STATUS_LABEL[key] ??
    VULN_FLOW_LABEL[key] ??
    key ??
    "—";
  return (
    <Chip className={cn("text-xs font-medium", className)} color={SCAN_STATUS_COLOR[key] ?? "default"} size="sm" variant="soft">
      {text}
    </Chip>
  );
}

const ROLE_COLOR: Record<string, ChipColor> = {
  admin: "accent",
  operator: "default",
  viewer: "default",
};

export function RoleChip({ role, className }: { role?: string | null; className?: string }) {
  const key = role ?? "";
  return (
    <Chip className={cn("text-xs font-medium", className)} color={ROLE_COLOR[key] ?? "default"} size="sm" variant="tertiary">
      {ROLE_LABEL[key] ?? key ?? "—"}
    </Chip>
  );
}

/** 通用轻量标签（分类、来源、模式等）。 */
export function TagChip({
  children,
  tone = "default",
  className,
}: {
  children: ReactNode;
  tone?: ChipColor;
  className?: string;
}) {
  return (
    <Chip className={cn("text-xs font-medium", className)} color={tone} size="sm" variant="soft">
      {children}
    </Chip>
  );
}

/** 侧边导航与状态栏使用的计数徽标。 */
export function CountBadge({
  value,
  tone = "default",
  className,
}: {
  value: ReactNode;
  tone?: "default" | "accent" | "danger" | "warning" | "success";
  className?: string;
}) {
  const toneClass = {
    default: "bg-default text-muted",
    accent: "bg-accent/10 text-accent",
    danger: "bg-danger/10 text-danger",
    warning: "bg-warning/12 text-warning",
    success: "bg-success/10 text-success",
  }[tone];

  return (
    <span
      className={cn(
        "tabular inline-flex h-5 min-w-5 items-center justify-center rounded-full px-1.5 text-[11px] font-medium",
        toneClass,
        className,
      )}
    >
      {value}
    </span>
  );
}
