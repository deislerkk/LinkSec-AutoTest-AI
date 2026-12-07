import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";

import { apiSilent } from "./api";
import { useAuth } from "./auth";
import type { SystemSettings } from "./types";

export const DEFAULT_SETTINGS: SystemSettings = {
  auth_enabled: true,
  approval_mode: false,
  approval_admin_bypass: false,
  c2_enabled: false,
  webshell_enabled: false,
  terminal_enabled: false,
  ai_mode: "single",
  llm_provider: "",
  llm_model: "",
  llm_api_key: "",
  llm_base_url: "",
  default_profile: "full_pentest",
  max_concurrent_scans: 3,
  timeout_seconds: 600,
};

interface SettingsContextValue {
  settings: SystemSettings;
  loading: boolean;
  /** 保存设置后调用，让导航门控与全局状态同步刷新。 */
  reload: () => Promise<void>;
}

const SettingsContext = createContext<SettingsContextValue | null>(null);

export function SettingsProvider({ children }: { children: React.ReactNode }) {
  const { user } = useAuth();
  const [settings, setSettings] = useState<SystemSettings>(DEFAULT_SETTINGS);
  const [loading, setLoading] = useState(false);

  const reload = useCallback(async () => {
    const result = await apiSilent<SystemSettings>("/settings");
    if (result) setSettings({ ...DEFAULT_SETTINGS, ...result });
  }, []);

  useEffect(() => {
    if (!user) {
      setSettings(DEFAULT_SETTINGS);
      return;
    }
    setLoading(true);
    void reload().finally(() => setLoading(false));
  }, [user, reload]);

  const value = useMemo<SettingsContextValue>(
    () => ({ settings, loading, reload }),
    [settings, loading, reload],
  );

  return <SettingsContext.Provider value={value}>{children}</SettingsContext.Provider>;
}

export function useSettings(): SettingsContextValue {
  const context = useContext(SettingsContext);
  if (!context) throw new Error("useSettings 必须在 SettingsProvider 内使用");
  return context;
}
