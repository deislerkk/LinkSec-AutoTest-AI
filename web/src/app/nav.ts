import type { ComponentType, SVGProps } from "react";
import {
  AntennaSignal,
  BookOpen,
  Bell,
  Bug,
  ClockArrowRotateLeft,
  Code,
  Cube,
  Database,
  Envelope,
  FaceRobot,
  FileMagnifier,
  FolderOpen,
  Gear,
  House,
  ListCheck,
  Persons,
  Puzzle,
  Route,
  ScalesBalanced,
  ShieldCheck,
  Sparkles,
  Target,
  Terminal,
  Wallet,
  Wrench,
} from "@gravity-ui/icons";

import type { ShellBadges } from "@/lib/shell-data";

export type FlagKey = "c2_enabled" | "webshell_enabled" | "terminal_enabled";

export interface NavItem {
  label: string;
  to: string;
  icon: ComponentType<SVGProps<SVGSVGElement>>;
  /** 功能收敛开关：关闭时该入口不渲染。 */
  flag?: FlagKey;
  /** 右侧计数徽标的数据来源。 */
  badge?: keyof ShellBadges;
  badgeTone?: "default" | "accent" | "danger" | "warning" | "success";
}

export interface NavSection {
  label: string;
  items: NavItem[];
}

export const NAV_SECTIONS: NavSection[] = [
  {
    label: "作战中心",
    items: [
      { label: "总览面板", to: "/", icon: House },
      { label: "项目管理", to: "/projects", icon: FolderOpen, badge: "projects", badgeTone: "accent" },
      { label: "扫描任务", to: "/scans", icon: Target, badge: "runningScans", badgeTone: "accent" },
      { label: "漏洞管理", to: "/vulns", icon: Bug, badge: "criticalVulns", badgeTone: "danger" },
      { label: "攻击链", to: "/chains", icon: Route },
      { label: "资产管理", to: "/assets", icon: Database },
      { label: "组件管理", to: "/components", icon: Cube, badge: "components" },
    ],
  },
  {
    label: "渗透工具",
    items: [
      { label: "C2 框架", to: "/c2", icon: AntennaSignal, flag: "c2_enabled", badge: "c2", badgeTone: "warning" },
      { label: "WebShell", to: "/webshells", icon: Code, flag: "webshell_enabled", badge: "webshells" },
      { label: "终端", to: "/terminal", icon: Terminal, flag: "terminal_enabled" },
    ],
  },
  {
    label: "工具与知识",
    items: [
      { label: "工具巡检", to: "/tools", icon: Wrench, badge: "missingTools", badgeTone: "warning" },
      { label: "知识库", to: "/knowledge", icon: BookOpen, badge: "knowledge" },
      { label: "技能包", to: "/skills", icon: Puzzle },
      { label: "任务管理", to: "/tasks", icon: ListCheck, badge: "pendingTasks", badgeTone: "warning" },
    ],
  },
  {
    label: "分析报告",
    items: [
      { label: "AI 分析", to: "/ai", icon: Sparkles },
      { label: "Token 用量", to: "/tokens", icon: Wallet },
      { label: "审计日志", to: "/audit", icon: ShieldCheck },
      { label: "扫描历史", to: "/history", icon: ClockArrowRotateLeft, badge: "completedScans", badgeTone: "success" },
    ],
  },
  {
    label: "源码审计",
    items: [{ label: "源码审计", to: "/code-audit", icon: FileMagnifier }],
  },
  {
    label: "智能体",
    items: [{ label: "智能体管理", to: "/agents", icon: FaceRobot, badge: "enabledAgents", badgeTone: "success" }],
  },
  {
    label: "系统",
    items: [
      { label: "通知", to: "/notifications", icon: Bell },
      { label: "机器人接入", to: "/bots", icon: Envelope },
      { label: "审批中心", to: "/approvals", icon: ScalesBalanced, badge: "pendingApprovals", badgeTone: "warning" },
      { label: "用户与角色", to: "/users", icon: Persons },
      { label: "系统设置", to: "/settings", icon: Gear },
    ],
  },
];
