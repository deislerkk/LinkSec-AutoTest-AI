import type { ReactNode } from "react";

import { cn } from "@/lib/cn";

export interface DetailItem {
  label: ReactNode;
  value: ReactNode;
  /** 占满整行（长文本、路径、日志）。 */
  span?: 1 | 2;
}

/** 详情页键值对网格：小标签 + 正文值。 */
export function DetailList({
  items,
  columns = 2,
  className,
}: {
  items: DetailItem[];
  columns?: 1 | 2 | 3;
  className?: string;
}) {
  const grid =
    columns === 3
      ? "grid-cols-1 sm:grid-cols-2 lg:grid-cols-3"
      : columns === 2
        ? "grid-cols-1 sm:grid-cols-2"
        : "grid-cols-1";

  return (
    <dl className={cn("grid gap-x-6 gap-y-3.5", grid, className)}>
      {items.map((item, index) => (
        <div className={cn("min-w-0", item.span === 2 && columns !== 1 && "sm:col-span-2")} key={index}>
          <dt className="text-xs font-medium text-muted">{item.label}</dt>
          <dd className="mt-0.5 break-words text-sm text-foreground">{item.value}</dd>
        </div>
      ))}
    </dl>
  );
}
