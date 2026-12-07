import { Suspense } from "react";
import { Outlet } from "react-router-dom";
import { Spinner } from "@heroui/react";

import { Sidebar } from "./Sidebar";
import { Statusbar } from "./Statusbar";
import { Topbar } from "./Topbar";

/** 控制台固定仪器框：52px 顶栏 + 240px 侧栏 + 内容滚动区 + 32px 状态条。 */
export function ConsoleLayout() {
  return (
    <div className="flex h-screen w-full flex-col overflow-hidden bg-background">
      <Topbar />
      <div className="flex min-h-0 flex-1">
        <Sidebar />
        <main className="min-w-0 flex-1 overflow-y-auto">
          <Suspense
            fallback={
              <div className="flex min-h-[60vh] items-center justify-center text-muted">
                <div className="flex flex-col items-center gap-3">
                  <Spinner size="md" />
                  <p className="text-sm">正在加载页面…</p>
                </div>
              </div>
            }
          >
            <Outlet />
          </Suspense>
        </main>
      </div>
      <Statusbar />
    </div>
  );
}
