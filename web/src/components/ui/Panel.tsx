import type { ReactNode } from "react";
import { Card } from "@heroui/react";

import { cn } from "@/lib/cn";

interface PanelProps {
  title?: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  /** 内容区是否自带内边距（表格等贴边内容传 false）。 */
  padded?: boolean;
  footer?: ReactNode;
  className?: string;
  contentClassName?: string;
}

/** 控制台面板：白底、1px 分隔线、可选头部与底部。 */
export function Panel({
  title,
  description,
  actions,
  children,
  padded = true,
  footer,
  className,
  contentClassName,
}: PanelProps) {
  const hasHeader = Boolean(title || description || actions);

  return (
    <Card className={cn("gap-0 overflow-hidden rounded-xl border border-separator p-0 shadow-surface", className)}>
      {hasHeader ? (
        <Card.Header className="flex flex-row items-center justify-between gap-3 border-b border-separator px-4 py-3">
          <div className="min-w-0">
            {title ? <Card.Title className="text-sm font-medium text-foreground">{title}</Card.Title> : null}
            {description ? (
              <Card.Description className="mt-0.5 text-xs text-muted">{description}</Card.Description>
            ) : null}
          </div>
          {actions ? <div className="flex shrink-0 items-center gap-2">{actions}</div> : null}
        </Card.Header>
      ) : null}
      <Card.Content className={cn(padded ? "p-4" : "p-0", contentClassName)}>{children}</Card.Content>
      {footer ? (
        <Card.Footer className="border-t border-separator px-4 py-2.5">{footer}</Card.Footer>
      ) : null}
    </Card>
  );
}
