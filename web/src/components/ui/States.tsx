import type { ReactNode } from "react";
import { Button, Skeleton, Spinner } from "@heroui/react";
import { ArrowRotateLeft, CircleInfo, TriangleExclamation } from "@gravity-ui/icons";

import { cn } from "@/lib/cn";

export function LoadingBlock({
  label = "加载中…",
  className,
}: {
  label?: string;
  className?: string;
}) {
  return (
    <div className={cn("flex flex-col items-center justify-center gap-3 py-12 text-muted", className)}>
      <Spinner size="md" />
      <p className="text-sm">{label}</p>
    </div>
  );
}

export function TableSkeleton({ rows = 6, className }: { rows?: number; className?: string }) {
  return (
    <div className={cn("w-full space-y-2 px-4 py-3", className)}>
      {Array.from({ length: rows }).map((_, index) => (
        <div className="flex items-center gap-4" key={index}>
          <Skeleton className="h-3.5 w-24 rounded" />
          <Skeleton className="h-3.5 flex-1 rounded" />
          <Skeleton className="h-3.5 w-20 rounded" />
          <Skeleton className="h-3.5 w-16 rounded" />
        </div>
      ))}
    </div>
  );
}

export interface EmptyStateProps {
  icon?: ReactNode;
  title: ReactNode;
  hint?: ReactNode;
  action?: ReactNode;
  className?: string;
}

export function EmptyState({ icon, title, hint, action, className }: EmptyStateProps) {
  return (
    <div
      className={cn(
        "flex w-full flex-col items-center justify-center gap-1.5 px-6 py-12 text-center",
        className,
      )}
    >
      <span className="mb-1 flex size-10 items-center justify-center rounded-full bg-default text-muted [&_svg]:size-5">
        {icon ?? <CircleInfo />}
      </span>
      <p className="text-sm font-medium text-foreground">{title}</p>
      {hint ? <p className="max-w-md text-xs leading-relaxed text-muted">{hint}</p> : null}
      {action ? <div className="mt-2">{action}</div> : null}
    </div>
  );
}

export function ErrorState({
  message,
  onRetry,
  className,
}: {
  message?: string | null;
  onRetry?: () => void;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "flex w-full flex-col items-center justify-center gap-2 px-6 py-12 text-center",
        className,
      )}
    >
      <span className="flex size-10 items-center justify-center rounded-full bg-danger/10 text-danger [&_svg]:size-5">
        <TriangleExclamation />
      </span>
      <p className="text-sm font-medium text-foreground">数据加载失败</p>
      {message ? <p className="max-w-lg break-words text-xs text-muted">{message}</p> : null}
      {onRetry ? (
        <Button className="mt-2" size="sm" variant="secondary" onPress={onRetry}>
          <ArrowRotateLeft className="size-4" />
          重试
        </Button>
      ) : null}
    </div>
  );
}
