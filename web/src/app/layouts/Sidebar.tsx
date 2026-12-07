import { NavLink } from "react-router-dom";

import { CountBadge } from "@/components/ui";
import { cn } from "@/lib/cn";
import { useSettings } from "@/lib/settings";
import { useShellData } from "@/lib/shell-data";

import { NAV_SECTIONS } from "../nav";

export function Sidebar() {
  const { settings } = useSettings();
  const { badges } = useShellData();

  return (
    <aside className="flex w-60 shrink-0 flex-col overflow-y-auto border-r border-separator bg-surface">
      <nav aria-label="主导航" className="flex flex-col gap-5 px-3 py-4">
        {NAV_SECTIONS.map((section) => {
          const items = section.items.filter((item) => !item.flag || settings[item.flag]);
          if (items.length === 0) return null;

          return (
            <div key={section.label}>
              <p className="px-2 pb-1.5 text-[11px] font-medium uppercase tracking-wider text-muted">
                {section.label}
              </p>
              <ul className="flex flex-col gap-0.5">
                {items.map((item) => {
                  const Icon = item.icon;
                  const count = item.badge ? badges[item.badge] : 0;

                  return (
                    <li key={item.to}>
                      <NavLink
                        className={({ isActive }) =>
                          cn(
                            "flex h-8 items-center gap-2.5 rounded-lg px-2 text-sm transition-colors",
                            isActive
                              ? "bg-accent/10 font-medium text-accent"
                              : "text-foreground hover:bg-default",
                          )
                        }
                        end={item.to === "/"}
                        to={item.to}
                      >
                        <Icon className="size-4 shrink-0 opacity-90" />
                        <span className="min-w-0 flex-1 truncate">{item.label}</span>
                        {count > 0 ? <CountBadge tone={item.badgeTone ?? "default"} value={count} /> : null}
                      </NavLink>
                    </li>
                  );
                })}
              </ul>
            </div>
          );
        })}
      </nav>
    </aside>
  );
}
