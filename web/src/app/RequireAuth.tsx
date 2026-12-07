import { Navigate } from "react-router-dom";

import { useAuth } from "@/lib/auth";

/** 全屏加载占位：仅用于会话恢复阶段。 */
function SessionLoading() {
  return (
    <div className="flex min-h-screen items-center justify-center bg-background">
      <div className="flex flex-col items-center gap-3 text-muted">
        <span
          aria-hidden="true"
          className="size-6 animate-spin rounded-full border-2 border-border border-t-accent"
        />
        <p className="text-sm">正在恢复会话…</p>
      </div>
    </div>
  );
}

export function RequireAuth({ children }: { children: React.ReactNode }) {
  const { user, loading, mustChangePassword } = useAuth();

  if (loading) return <SessionLoading />;
  if (!user) return <Navigate replace to="/login" />;
  if (mustChangePassword) return <Navigate replace to="/change-password" />;

  return <>{children}</>;
}
