import type { ReactNode } from "react";
import { SearchField } from "@heroui/react";

import { cn } from "@/lib/cn";

/** 技术值：CVE、主机、端口、路径、时间戳。 */
export function Mono({ children, className }: { children: ReactNode; className?: string }) {
  return <span className={cn("mono-value text-foreground", className)}>{children}</span>;
}

/** 工具条：筛选器、搜索框、次要操作。 */
export function Toolbar({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div className={cn("flex flex-wrap items-center gap-2", className)}>{children}</div>
  );
}

export function SectionLabel({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <p className={cn("text-xs font-medium uppercase tracking-wide text-muted", className)}>
      {children}
    </p>
  );
}

export function SearchInput({
  value,
  onChange,
  placeholder = "搜索…",
  ariaLabel,
  className,
}: {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  ariaLabel?: string;
  className?: string;
}) {
  return (
    <SearchField
      aria-label={ariaLabel ?? placeholder}
      className={cn("w-full sm:w-64", className)}
      value={value}
      onChange={onChange}
    >
      <SearchField.Group>
        <SearchField.SearchIcon />
        <SearchField.Input placeholder={placeholder} />
        <SearchField.ClearButton />
      </SearchField.Group>
    </SearchField>
  );
}
