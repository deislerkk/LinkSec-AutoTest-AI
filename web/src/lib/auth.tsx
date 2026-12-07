import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";

import { api, apiSilent, getToken, setToken, UNAUTHORIZED_EVENT } from "./api";
import type { User } from "./types";

interface LoginResponse {
  token: string;
  must_change_password?: boolean;
  user: User;
}

function normalizeUser(user: User | null): User | null {
  if (!user) return null;
  return { ...user, must_change_password: Boolean(user.must_change_password) };
}

interface AuthContextValue {
  user: User | null;
  loading: boolean;
  mustChangePassword: boolean;
  login: (username: string, password: string) => Promise<{ mustChangePassword: boolean }>;
  logout: () => Promise<void>;
  changePassword: (oldPassword: string, newPassword: string) => Promise<void>;
  refreshUser: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const [mustChangePassword, setMustChangePassword] = useState(false);

  const refreshUser = useCallback(async () => {
    const current = await api<User>("/auth/me");
    setUser(normalizeUser(current));
    setMustChangePassword(Boolean(current?.must_change_password));
  }, []);

  useEffect(() => {
    let alive = true;

    const bootstrap = async () => {
      if (!getToken()) {
        if (alive) setLoading(false);
        return;
      }
      try {
        const current = await api<User>("/auth/me");
        if (!alive) return;
        setUser(normalizeUser(current));
        setMustChangePassword(Boolean(current?.must_change_password));
      } catch {
        setToken(null);
        if (alive) setUser(null);
      } finally {
        if (alive) setLoading(false);
      }
    };

    void bootstrap();

    const onUnauthorized = () => {
      setUser(null);
      setMustChangePassword(false);
    };
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized);

    return () => {
      alive = false;
      window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    };
  }, []);

  const login = useCallback(async (username: string, password: string) => {
    const result = await api<LoginResponse>("/auth/login", {
      method: "POST",
      body: { username, password },
    });
    setToken(result.token);
    setUser(normalizeUser(result.user));
    setMustChangePassword(Boolean(result.must_change_password));
    return { mustChangePassword: Boolean(result.must_change_password) };
  }, []);

  const logout = useCallback(async () => {
    await apiSilent("/auth/logout", { method: "POST" });
    setToken(null);
    setUser(null);
    setMustChangePassword(false);
  }, []);

  const changePassword = useCallback(async (oldPassword: string, newPassword: string) => {
    await api("/auth/password", {
      method: "POST",
      body: { old_password: oldPassword, new_password: newPassword },
    });
    // 后端会吊销旧令牌，必须重新登录。
    setToken(null);
    setUser(null);
    setMustChangePassword(false);
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({ user, loading, mustChangePassword, login, logout, changePassword, refreshUser }),
    [user, loading, mustChangePassword, login, logout, changePassword, refreshUser],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) throw new Error("useAuth 必须在 AuthProvider 内使用");
  return context;
}
