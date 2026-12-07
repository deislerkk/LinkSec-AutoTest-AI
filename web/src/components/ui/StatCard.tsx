import type { ReactNode } from "react";
import { Card } from "@heroui/react";

import { cn } from "@/lib/cn";

const TONE_CLASS = {
  default: "text-foreground",
  accent: "text-accent",
  success: "text-success",
  warning: "text-warning",
  danger: "text-danger",
  muted: "text-muted",
} as const;

export type StatTone = keyof typeof TONE_CLASS;

interface StatCardProps {
  label: ReactNode;
  value: ReactNode;
  hint?: ReactNode;
  icon?: ReactNode;
  tone?: StatTone;
  className?: string;
}

/** KPI 卡片：安静的小标签 + 突出的数字 + 一句上下文。 */
export function StatCard({ label, value, hint, icon, tone = "default", className }: StatCardProps) {
  return (
    <Card className={cn("gap-0 rounded-xl border border-separator p-0 shadow-surface", className)}>
      <Card.Content className="px-4 py-3.5">
        <div className="flex items-center justify-between gap-2">
          <p className="text-xs font-medium text-muted">{label}</p>
          {icon ? <span className="text-muted [&_svg]:size-4">{icon}</span> : null}
        </div>
        <p className={cn("tabular mt-1.5 text-2xl font-semibold leading-tight", TONE_CLASS[tone])}>
          {value}
        </p>
        {hint ? <p className="mt-1 text-xs text-muted">{hint}</p> : null}
      </Card.Content>
    </Card>
  );
}
