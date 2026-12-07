import type { ReactNode } from "react";
import { Avatar } from "@heroui/react";

import { cn } from "@/lib/cn";
import { initials } from "@/lib/format";

interface IdentityCellProps {
  name?: string | null;
  description?: ReactNode;
  icon?: ReactNode;
  className?: string;
}

/**
 * 身份行：14px/500 主名称 + 12px 弱化副标签。
 * 统一项目中用户、主机、资产、智能体等“身份 + 说明”行。
 */
export function IdentityCell({ name, description, icon, className }: IdentityCellProps) {
  return (
    <div className={cn("flex min-w-0 items-center gap-2.5", className)}>
      {icon ? (
        <span className="flex size-7 shrink-0 items-center justify-center rounded-full bg-default text-muted [&_svg]:size-4">
          {icon}
        </span>
      ) : (
        <Avatar className="shrink-0" size="sm">
          <Avatar.Fallback className="text-[11px] font-medium">{initials(name)}</Avatar.Fallback>
        </Avatar>
      )}
      <div className="min-w-0">
        <p className="truncate text-sm font-medium leading-tight text-foreground">{name || "—"}</p>
        {description ? (
          <p className="truncate text-xs leading-tight text-muted">{description}</p>
        ) : null}
      </div>
    </div>
  );
}
