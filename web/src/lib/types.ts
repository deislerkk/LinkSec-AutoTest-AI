/** 后端契约类型（与 goserver/internal/httpapi 对齐）。 */

export interface User {
  id: string;
  username: string;
  name: string;
  role: string;
  status?: string;
  created_at?: string;
  last_login?: string;
  must_change_password?: boolean;
}

export interface ApiList<T> {
  data: T[];
  total: number;
  page: number;
  pages: number;
  per_page: number;
}

export interface HealthInfo {
  platform?: string;
  status?: string;
  version?: string;
  timestamp?: string;
  tools_available?: Record<string, boolean>;
}

export interface SystemSettings {
  auth_enabled: boolean;
  approval_mode: boolean;
  approval_admin_bypass: boolean;
  c2_enabled: boolean;
  webshell_enabled: boolean;
  terminal_enabled: boolean;
  ai_mode: string;
  llm_provider: string;
  llm_model: string;
  llm_api_key: string;
  llm_base_url: string;
  default_profile: string;
  max_concurrent_scans: number;
  timeout_seconds: number;
  [key: string]: unknown;
}

export interface DashboardData {
  by_severity?: Record<string, number>;
  running_scans?: number;
  tools_available?: number;
  total_scans?: number;
  total_vulns?: number;
  [key: string]: unknown;
}
