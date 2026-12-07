import { Avatar, Button, Dropdown, Label } from "@heroui/react";
import {
  ArrowUpRightFromSquare,
  ChevronDown,
  CircleCheck,
  CircleXmark,
  Lock,
  ShieldCheck,
} from "@gravity-ui/icons";
import { useNavigate } from "react-router-dom";

import { cn } from "@/lib/cn";
import { useAuth } from "@/lib/auth";
import { initials } from "@/lib/format";
import { ROLE_LABEL } from "@/lib/labels";
import { useSettings } from "@/lib/settings";
import { useShellData } from "@/lib/shell-data";

export function Topbar() {
  const { user, logout } = useAuth();
  const { health, online } = useShellData();
  const { settings } = useSettings();
  const navigate = useNavigate();
  const version = health?.version ?? "4.3.0";

  const handleAction = async (key: string) => {
    if (key === "password") {
      navigate("/change-password");
      return;
    }
    if (key === "logout") {
      await logout();
      navigate("/login", { replace: true });
    }
  };

  return (
    <header className="flex h-14 shrink-0 items-center justify-between gap-4 border-b border-separator bg-surface px-4 shadow-surface">
      <div className="flex min-w-0 items-center gap-3">
        <span className="flex size-8 items-center justify-center rounded-lg bg-accent text-accent-foreground">
          <ShieldCheck className="size-5" />
        </span>
        <div className="flex min-w-0 items-baseline gap-2">
          <span className="truncate text-[15px] font-semibold tracking-tight text-foreground">
            LinkSec·AutoTest AI
          </span>
          <span className="rounded-full border border-separator px-1.5 py-0.5 text-[11px] font-medium text-muted">
            v{version}
          </span>
        </div>
      </div>

      <div className="flex items-center gap-3">
        {settings.approval_mode ? (
          <span className="hidden items-center gap-1 text-xs text-muted lg:flex">
            <Lock className="size-3.5" />
            审批模式已开启
          </span>
        ) : null}

        <span
          className="flex items-center gap-1.5 text-xs text-muted"
          title={online === null ? "正在探测后端" : online ? "后端在线" : "后端离线"}
        >
          {online === null ? (
            <span
              aria-hidden="true"
              className="size-3 animate-spin rounded-full border-2 border-border border-t-accent"
            />
          ) : online ? (
            <CircleCheck className="size-3.5 text-success" />
          ) : (
            <CircleXmark className="size-3.5 text-danger" />
          )}
          <span className={cn(online === null ? "text-muted" : online ? "text-success" : "text-danger")}>
            {online === null ? "连接中…" : online ? "平台运行中" : "后端离线"}
          </span>
        </span>

        <Dropdown>
          <Button className="h-9 gap-2 px-1.5" variant="tertiary">
            <Avatar size="sm">
              <Avatar.Fallback className="text-[11px] font-medium">
                {initials(user?.name || user?.username).slice(0, 1)}
              </Avatar.Fallback>
            </Avatar>
            <span className="hidden text-sm font-medium sm:inline">
              {user?.name || user?.username || "未登录"}
            </span>
            <ChevronDown className="size-3.5 text-muted" />
          </Button>
          <Dropdown.Popover>
            <Dropdown.Menu onAction={(key) => void handleAction(String(key))}>
              <Dropdown.Item isDisabled id="identity" textValue={user?.role ? ROLE_LABEL[user.role] : "账号"}>
                <Label>
                  <span className="flex flex-col">
                    <span className="text-sm font-medium text-foreground">{user?.name || user?.username}</span>
                    <span className="text-xs text-muted">
                      {ROLE_LABEL[user?.role ?? ""] ?? user?.role ?? "—"} · {user?.username}
                    </span>
                  </span>
                </Label>
              </Dropdown.Item>
              <Dropdown.Item id="password" textValue="修改密码">
                <Label>
                  <span className="flex items-center gap-2">
                    <Lock className="size-4 text-muted" />
                    修改密码
                  </span>
                </Label>
              </Dropdown.Item>
              <Dropdown.Item id="logout" textValue="退出登录" variant="danger">
                <Label>
                  <span className="flex items-center gap-2">
                    <ArrowUpRightFromSquare className="size-4" />
                    退出登录
                  </span>
                </Label>
              </Dropdown.Item>
            </Dropdown.Menu>
          </Dropdown.Popover>
        </Dropdown>
      </div>
    </header>
  );
}
