// 应用外壳：莱茵风登录层 + HeroUI 布局（侧边导航/顶栏/页面路由）+ 全局状态。
import {useCallback, useEffect, useMemo, useState} from "react";
import {Button, Chip, Dropdown, ListBox} from "@heroui/react";
import BootOverlay from "./components/BootOverlay";
import {IconChevronRight, IconShieldLock} from "./components/icons";
import {api, get, getToken, setToken} from "./api";
import {VERSION} from "./version";
import {pages} from "./pages";

// 导航分组（收敛策略：C2/WebShell/终端 按 settings 开关显示）
const NAV_SECTIONS = [
  {
    label: "作战中心",
    items: [
      {id: "dashboard", name: "总览面板"},
      {id: "projects", name: "项目管理"},
      {id: "scans", name: "扫描任务"},
      {id: "vulns", name: "漏洞管理"},
      {id: "chains", name: "攻击链"},
      {id: "assets", name: "资产管理"},
      {id: "components", name: "组件管理"},
    ],
  },
  {
    label: "渗透工具",
    converge: ["c2", "webshells", "terminal"],
    items: [
      {id: "c2", name: "C2 框架", key: "c2_enabled"},
      {id: "webshells", name: "WebShell", key: "webshell_enabled"},
      {id: "terminal", name: "终端", key: "terminal_enabled"},
    ],
  },
  {label: "工具巡检", items: [{id: "tools", name: "工具巡检"}]},
  {label: "源码审计", items: [{id: "caudit", name: "源码审计"}]},
  {label: "智能体", items: [{id: "agents", name: "智能体管理"}]},
  {
    label: "知识与技能",
    items: [
      {id: "knowledge", name: "知识库"},
      {id: "skills", name: "技能包"},
      {id: "tasks", name: "任务管理"},
    ],
  },
  {
    label: "分析报告",
    items: [
      {id: "ai", name: "AI 分析"},
      {id: "tokens", name: "Token 用量"},
      {id: "audit", name: "审计日志"},
      {id: "history", name: "扫描历史"},
    ],
  },
  {
    label: "系统",
    items: [
      {id: "notifications", name: "通知"},
      {id: "bots", name: "机器人接入"},
      {id: "approvals", name: "审批中心"},
      {id: "users", name: "用户与角色"},
      {id: "settings", name: "系统设置"},
    ],
  },
];

export default function App() {
  const [user, setUser] = useState(null);
  const [settings, setSettings] = useState({});
  const [page, setPage] = useState("dashboard");
  const [toasts, setToasts] = useState([]);

  const notify = useCallback((message, tone = "default") => {
    const id = `${Date.now()}-${Math.random()}`;
    setToasts((t) => [...t, {id, message, tone}]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 3000);
  }, []);

  const refreshSettings = useCallback(async () => {
    try {
      const s = await get("/api/settings");
      setSettings(s || {});
    } catch {
      /* 静默失败，保持旧设置 */
    }
  }, []);

  // 未授权事件 → 回到登录层
  useEffect(() => {
    const onUnauthorized = () => setUser(null);
    window.addEventListener("linksec:unauthorized", onUnauthorized);
    return () => window.removeEventListener("linksec:unauthorized", onUnauthorized);
  }, []);

  // 已有 token 时尝试恢复会话
  useEffect(() => {
    if (!user && getToken()) {
      api("/api/auth/me")
        .then((d) => {
          setUser({name: d.name, username: d.username, role: d.role});
          refreshSettings();
        })
        .catch(() => {});
    }
  }, [user, refreshSettings]);

  const handleLogin = useCallback(
    (u) => {
      setUser(u);
      refreshSettings();
    },
    [refreshSettings],
  );

  const visibleSections = useMemo(() => {
    if (!settings) return NAV_SECTIONS;
    return NAV_SECTIONS.map((sec) => {
      if (!sec.converge) return sec;
      return {
        ...sec,
        items: sec.items.filter((it) => !it.key || settings[it.key]),
      };
    }).filter((sec) => sec.items.length > 0);
  }, [settings]);

  const CurrentPage = pages[page]?.component || pages.dashboard.component;

  if (!user) {
    return <BootOverlay onLogin={handleLogin} />;
  }

  return (
    <div className="flex h-full flex-col">
      {/* 顶栏 */}
      <header className="flex h-14 shrink-0 items-center justify-between border-b border-border bg-surface px-6">
        <div className="flex items-center gap-3">
          <IconShieldLock aria-label="平台标识" className="size-6 text-accent" />
          <span className="text-lg font-bold text-foreground">LinkSec·AutoTest AI</span>
          <Chip color="accent" size="sm" variant="flat">
            v{VERSION}
          </Chip>
        </div>
        <Dropdown>
          <Button variant="secondary" size="sm">
            {user.name}（{user.role}）
            <IconChevronRight className="size-4 rotate-90" aria-hidden="true" />
          </Button>
          <Dropdown.Popover>
            <ListBox aria-label="用户菜单">
              <ListBox.Item key="logout" id="logout" textValue="退出登录" onPress={logout}>
                退出登录
              </ListBox.Item>
            </ListBox>
          </Dropdown.Popover>
        </Dropdown>
      </header>

      {/* 主体 */}
      <div className="flex min-h-0 flex-1">
        <nav className="w-56 shrink-0 overflow-y-auto border-r border-border bg-surface p-3">
          {visibleSections.map((sec) => (
            <div key={sec.label} className="mb-4">
              <p className="mb-2 px-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                {sec.label}
              </p>
              <div className="flex flex-col gap-1">
                {sec.items.map((it) => (
                  <Button
                    key={it.id}
                    variant={page === it.id ? "primary" : "ghost"}
                    size="sm"
                    className="justify-start"
                    onPress={() => setPage(it.id)}
                  >
                    {it.name}
                  </Button>
                ))}
              </div>
            </div>
          ))}
        </nav>
        <main className="min-w-0 flex-1 overflow-y-auto p-6">
          <CurrentPage notify={notify} settings={settings} refreshSettings={refreshSettings} />
        </main>
      </div>

      {/* Toast 层（语义 token 化） */}
      <div className="pointer-events-none fixed inset-x-0 bottom-6 z-50 flex flex-col items-center gap-2">
        {toasts.map((t) => (
          <Chip key={t.id} color={t.tone === "danger" ? "danger" : t.tone === "success" ? "success" : "default"}>
            {t.message}
          </Chip>
        ))}
      </div>
    </div>
  );

  function logout() {
    api("/api/auth/logout", {method: "POST"}).catch(() => {});
    setToken("");
    setUser(null);
  }
}
