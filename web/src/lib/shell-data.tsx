import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";

import { apiSilent } from "./api";
import { useAuth } from "./auth";
import { useSettings } from "./settings";
import type { DashboardData, HealthInfo } from "./types";

export interface ShellBadges {
  projects: number;
  scans: number;
  runningScans: number;
  criticalVulns: number;
  totalVulns: number;
  c2: number;
  webshells: number;
  pendingTasks: number;
  completedScans: number;
  knowledge: number;
  components: number;
  missingTools: number;
  enabledAgents: number;
  pendingApprovals: number;
}

const EMPTY_BADGES: ShellBadges = {
  projects: 0,
  scans: 0,
  runningScans: 0,
  criticalVulns: 0,
  totalVulns: 0,
  c2: 0,
  webshells: 0,
  pendingTasks: 0,
  completedScans: 0,
  knowledge: 0,
  components: 0,
  missingTools: 0,
  enabledAgents: 0,
  pendingApprovals: 0,
};

interface ShellDataContextValue {
  badges: ShellBadges;
  health: HealthInfo | null;
  /** null = 尚未完成首次探测；true/false = 在线/离线。 */
  online: boolean | null;
  loading: boolean;
  refresh: () => Promise<void>;
}

const ShellDataContext = createContext<ShellDataContextValue | null>(null);

interface NamedItem {
  status?: string;
  alive?: boolean;
  enabled?: boolean;
}

export function ShellDataProvider({ children }: { children: React.ReactNode }) {
  const { user } = useAuth();
  const { settings } = useSettings();
  const [badges, setBadges] = useState<ShellBadges>(EMPTY_BADGES);
  const [health, setHealth] = useState<HealthInfo | null>(null);
  const [loading, setLoading] = useState(false);
  const badgesInFlight = useRef(false);

  /** 健康探测是轻量请求，独立于徽标刷新，避免被 /tools/status 等慢接口拖住。 */
  const refreshHealth = useCallback(async () => {
    setHealth(await apiSilent<HealthInfo>("/health"));
  }, []);

  const refreshBadges = useCallback(async () => {
    if (!user || badgesInFlight.current) return;
    badgesInFlight.current = true;
    setLoading(true);
    try {
      const [dashboard, projects, scans, tasks, knowledge, compStats, tools, agents, approvals] =
        await Promise.all([
          apiSilent<DashboardData>("/dashboard"),
          apiSilent<NamedItem[]>("/projects"),
          apiSilent<NamedItem[]>("/scans"),
          apiSilent<NamedItem[]>("/tasks"),
          apiSilent<NamedItem[]>("/knowledge"),
          apiSilent<{ total?: number }>("/components/stats"),
          apiSilent<{ missing?: string[] }>("/tools/status"),
          apiSilent<NamedItem[]>("/agents"),
          apiSilent<NamedItem[]>("/approvals"),
        ]);

      const c2 = settings.c2_enabled ? await apiSilent<NamedItem[]>("/c2/sessions") : null;
      const webshells = settings.webshell_enabled ? await apiSilent<NamedItem[]>("/webshells") : null;

      setBadges({
        projects: projects?.length ?? 0,
        scans: dashboard?.total_scans ?? scans?.length ?? 0,
        runningScans:
          dashboard?.running_scans ?? (scans ?? []).filter((item) => item.status === "running").length,
        criticalVulns: dashboard?.by_severity?.critical ?? 0,
        totalVulns: dashboard?.total_vulns ?? 0,
        c2: (c2 ?? []).filter((item) => item.alive).length,
        webshells: webshells?.length ?? 0,
        pendingTasks: (tasks ?? []).filter((item) => item.status === "pending").length,
        completedScans: (scans ?? []).filter((item) => item.status === "completed").length,
        knowledge: knowledge?.length ?? 0,
        components: compStats?.total ?? 0,
        missingTools: tools?.missing?.length ?? 0,
        enabledAgents: (agents ?? []).filter((item) => item.enabled).length,
        pendingApprovals: (approvals ?? []).filter((item) => item.status === "pending").length,
      });
    } finally {
      badgesInFlight.current = false;
      setLoading(false);
    }
  }, [user, settings.c2_enabled, settings.webshell_enabled]);

  const refresh = useCallback(async () => {
    await Promise.all([refreshHealth(), refreshBadges()]);
  }, [refreshHealth, refreshBadges]);

  useEffect(() => {
    if (!user) {
      setBadges(EMPTY_BADGES);
      setHealth(null);
      return;
    }
    void refreshHealth();
    void refreshBadges();
    const healthTimer = window.setInterval(() => void refreshHealth(), 15000);
    const badgeTimer = window.setInterval(() => void refreshBadges(), 20000);
    return () => {
      window.clearInterval(healthTimer);
      window.clearInterval(badgeTimer);
    };
  }, [user, refreshHealth, refreshBadges]);

  const value = useMemo<ShellDataContextValue>(
    () => ({
      badges,
      health,
      online: health ? health.status === "online" || Boolean(health.status) : null,
      loading,
      refresh,
    }),
    [badges, health, loading, refresh],
  );

  return <ShellDataContext.Provider value={value}>{children}</ShellDataContext.Provider>;
}

export function useShellData(): ShellDataContextValue {
  const context = useContext(ShellDataContext);
  if (!context) throw new Error("useShellData 必须在 ShellDataProvider 内使用");
  return context;
}
