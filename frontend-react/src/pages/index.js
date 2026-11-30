// 页面注册表。
import {Dashboard, Projects, Scans, Vulns, Chains, Assets, Components} from "./ops";
import {Tools, CodeAudit} from "./tools";
import Agents from "./agents";
import {Knowledge, Skills, Tasks} from "./knowledge";
import {AI, Tokens, Audit, History} from "./analysis";
import {Notifications, Bots, Approvals, Users, Settings} from "./system";
import {C2, Webshells, Terminal} from "./redteam";

export const pages = {
  dashboard: {component: Dashboard},
  projects: {component: Projects},
  scans: {component: Scans},
  vulns: {component: Vulns},
  chains: {component: Chains},
  assets: {component: Assets},
  components: {component: Components},
  tools: {component: Tools},
  caudit: {component: CodeAudit},
  agents: {component: Agents},
  knowledge: {component: Knowledge},
  skills: {component: Skills},
  tasks: {component: Tasks},
  ai: {component: AI},
  tokens: {component: Tokens},
  audit: {component: Audit},
  history: {component: History},
  notifications: {component: Notifications},
  bots: {component: Bots},
  approvals: {component: Approvals},
  users: {component: Users},
  settings: {component: Settings},
  c2: {component: C2},
  webshells: {component: Webshells},
  terminal: {component: Terminal},
};
