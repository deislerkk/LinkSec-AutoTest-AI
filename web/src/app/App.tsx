import { lazy } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { ConsoleLayout } from "./layouts/ConsoleLayout";
import { NotFoundPage } from "./pages/NotFoundPage";
import { ChangePasswordPage } from "./pages/ChangePasswordPage";
import { LoginPage } from "./pages/LoginPage";
import { RequireAuth } from "./RequireAuth";

/**
 * 页面按路由懒加载：各页面独立 chunk，单个页面的编译错误不会拖垮整个控制台，
 * 也让首屏只加载壳与登录/总览所需代码。
 */
const DashboardPage = lazy(() =>
  import("@/features/dashboard/DashboardPage").then((m) => ({ default: m.DashboardPage })),
);
const ProjectsPage = lazy(() =>
  import("@/features/projects/ProjectsPage").then((m) => ({ default: m.ProjectsPage })),
);
const ScansPage = lazy(() => import("@/features/scans/ScansPage").then((m) => ({ default: m.ScansPage })));
const HistoryPage = lazy(() =>
  import("@/features/history/HistoryPage").then((m) => ({ default: m.HistoryPage })),
);
const VulnsPage = lazy(() => import("@/features/vulns/VulnsPage").then((m) => ({ default: m.VulnsPage })));
const ChainsPage = lazy(() => import("@/features/chains/ChainsPage").then((m) => ({ default: m.ChainsPage })));
const AssetsPage = lazy(() => import("@/features/assets/AssetsPage").then((m) => ({ default: m.AssetsPage })));
const ComponentsPage = lazy(() =>
  import("@/features/components/ComponentsPage").then((m) => ({ default: m.ComponentsPage })),
);
const ToolsPage = lazy(() => import("@/features/tools/ToolsPage").then((m) => ({ default: m.ToolsPage })));
const KnowledgePage = lazy(() =>
  import("@/features/knowledge/KnowledgePage").then((m) => ({ default: m.KnowledgePage })),
);
const SkillsPage = lazy(() => import("@/features/skills/SkillsPage").then((m) => ({ default: m.SkillsPage })));
const NotificationsPage = lazy(() =>
  import("@/features/notifications/NotificationsPage").then((m) => ({ default: m.NotificationsPage })),
);
const C2Page = lazy(() => import("@/features/c2/C2Page").then((m) => ({ default: m.C2Page })));
const WebshellsPage = lazy(() =>
  import("@/features/webshells/WebshellsPage").then((m) => ({ default: m.WebshellsPage })),
);
const TerminalPage = lazy(() =>
  import("@/features/terminal/TerminalPage").then((m) => ({ default: m.TerminalPage })),
);
const TasksPage = lazy(() => import("@/features/tasks/TasksPage").then((m) => ({ default: m.TasksPage })));
const ApprovalsPage = lazy(() =>
  import("@/features/approvals/ApprovalsPage").then((m) => ({ default: m.ApprovalsPage })),
);
const BotsPage = lazy(() => import("@/features/bots/BotsPage").then((m) => ({ default: m.BotsPage })));
const AiPage = lazy(() => import("@/features/ai/AiPage").then((m) => ({ default: m.AiPage })));
const TokensPage = lazy(() => import("@/features/tokens/TokensPage").then((m) => ({ default: m.TokensPage })));
const AuditPage = lazy(() => import("@/features/audit/AuditPage").then((m) => ({ default: m.AuditPage })));
const SettingsPage = lazy(() =>
  import("@/features/settings/SettingsPage").then((m) => ({ default: m.SettingsPage })),
);
const UsersPage = lazy(() => import("@/features/users/UsersPage").then((m) => ({ default: m.UsersPage })));
const AgentsPage = lazy(() => import("@/features/agents/AgentsPage").then((m) => ({ default: m.AgentsPage })));
const CodeAuditPage = lazy(() =>
  import("@/features/codeaudit/CodeAuditPage").then((m) => ({ default: m.CodeAuditPage })),
);

function App() {
  return (
    <Routes>
        <Route element={<LoginPage />} path="/login" />
        <Route element={<ChangePasswordPage />} path="/change-password" />
        <Route
          element={
            <RequireAuth>
              <ConsoleLayout />
            </RequireAuth>
          }
        >
          <Route element={<DashboardPage />} index />
          <Route element={<ProjectsPage />} path="/projects" />
          <Route element={<ScansPage />} path="/scans" />
          <Route element={<HistoryPage />} path="/history" />
          <Route element={<VulnsPage />} path="/vulns" />
          <Route element={<ChainsPage />} path="/chains" />
          <Route element={<AssetsPage />} path="/assets" />
          <Route element={<ComponentsPage />} path="/components" />
          <Route element={<ToolsPage />} path="/tools" />
          <Route element={<KnowledgePage />} path="/knowledge" />
          <Route element={<SkillsPage />} path="/skills" />
          <Route element={<NotificationsPage />} path="/notifications" />
          <Route element={<C2Page />} path="/c2" />
          <Route element={<WebshellsPage />} path="/webshells" />
          <Route element={<TerminalPage />} path="/terminal" />
          <Route element={<TasksPage />} path="/tasks" />
          <Route element={<ApprovalsPage />} path="/approvals" />
          <Route element={<BotsPage />} path="/bots" />
          <Route element={<AiPage />} path="/ai" />
          <Route element={<TokensPage />} path="/tokens" />
          <Route element={<AuditPage />} path="/audit" />
          <Route element={<SettingsPage />} path="/settings" />
          <Route element={<UsersPage />} path="/users" />
          <Route element={<AgentsPage />} path="/agents" />
          <Route element={<CodeAuditPage />} path="/code-audit" />
          <Route element={<NotFoundPage />} path="*" />
        </Route>
        <Route element={<Navigate replace to="/" />} path="*" />
    </Routes>
  );
}

export default App;
