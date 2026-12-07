import { useEffect, useMemo, useState } from "react";
import {
  Button,
  Input,
  Label,
  ListBox,
  NumberField,
  Select,
  Switch,
  TextField,
  toast,
} from "@heroui/react";
import {
  ArrowRotateLeft,
  Cpu,
  FloppyDisk,
  Gear,
  ShieldCheck,
  Sparkles,
  Wrench,
} from "@gravity-ui/icons";

import {
  ConfirmDialog,
  DetailList,
  PageContainer,
  PageHeader,
  Panel,
  TagChip,
} from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { fmtNumber } from "@/lib/format";
import { useAsyncData } from "@/lib/hooks";
import { LLM_PROVIDER_LABEL, SCAN_PROFILE_LABEL } from "@/lib/labels";
import { DEFAULT_SETTINGS, useSettings } from "@/lib/settings";
import type { HealthInfo } from "@/lib/types";
import type { SystemSettings } from "@/lib/types";

interface StorageInfo {
  backend?: string;
  db_path?: string;
  units?: number;
}

interface ToolItem {
  name: string;
  title?: string;
  desc?: string;
  available?: boolean;
  path?: string;
  version?: string;
}

interface ToolsStatus {
  tools?: ToolItem[];
  missing?: string[];
  total?: number;
  available?: number;
}

interface SettingsBundle {
  settings: SystemSettings;
  storage: StorageInfo | null;
  health: HealthInfo | null;
  tools: ToolsStatus | null;
}

type ToggleKey =
  | "auth_enabled"
  | "approval_mode"
  | "approval_admin_bypass"
  | "c2_enabled"
  | "webshell_enabled"
  | "terminal_enabled";

type DangerousConfirm = {
  key: ToggleKey;
  next: boolean;
  title: string;
  description: string;
};

const PROVIDER_OPTIONS: Array<{ key: string; label: string }> = [
  { key: "none", label: "未配置（使用环境变量/模拟）" },
  { key: "glm", label: "智谱 GLM" },
  { key: "zai", label: "Z.ai GLM" },
  { key: "deepseek", label: "DeepSeek" },
  { key: "kimi", label: "Kimi（月之暗面）" },
  { key: "qwen", label: "通义千问" },
  { key: "openai", label: "OpenAI" },
  { key: "anthropic", label: "Anthropic Claude" },
  { key: "openai_compatible", label: "OpenAI 兼容（自定义）" },
  { key: "mock", label: "模拟模式" },
];

const BASE_PRESETS: Record<string, string> = {
  glm: "https://open.bigmodel.cn/api/paas/v4",
  zai: "https://api.z.ai/api/paas/v4",
  deepseek: "https://api.deepseek.com/v1",
  kimi: "https://api.moonshot.cn/v1",
  qwen: "https://dashscope.aliyuncs.com/compatible-mode/v1",
  openai: "https://api.openai.com/v1",
};

const AI_MODE_OPTIONS: Array<{ key: string; label: string }> = [
  { key: "single", label: "单智能体" },
  { key: "deep", label: "深度模式" },
  { key: "plan-execute", label: "计划-执行" },
  { key: "supervisor", label: "监督模式" },
];

const TOGGLES: Array<{ key: ToggleKey; title: string; description: string }> = [
  {
    key: "auth_enabled",
    title: "登录保护",
    description: "关闭后所有 /api 接口免登录访问，仅建议在内网可信演示环境临时关闭。",
  },
  {
    key: "approval_mode",
    title: "人机协同审批",
    description: "开启后 C2 / WebShell / 终端等高危操作需进入审批中心，由管理员批准后执行。",
  },
  {
    key: "approval_admin_bypass",
    title: "管理员免审批",
    description: "开启后 admin 执行高危操作跳过审批；默认关闭，保持审批留痕。",
  },
  {
    key: "c2_enabled",
    title: "C2 框架入口",
    description: "默认收敛隐藏；开启后侧边栏出现 C2 框架入口，相关接口可用。",
  },
  {
    key: "webshell_enabled",
    title: "WebShell 入口",
    description: "默认收敛隐藏；开启后侧边栏出现 WebShell 入口，相关接口可用。",
  },
  {
    key: "terminal_enabled",
    title: "终端入口",
    description: "默认收敛隐藏；开启后侧边栏出现终端入口，相关接口可用。",
  },
];

function dangerousConfirm(key: ToggleKey, next: boolean): DangerousConfirm | null {
  if (key === "auth_enabled" && !next) {
    return {
      key,
      next,
      title: "关闭登录保护？",
      description:
        "关闭后所有 /api 接口将免登录访问，任何能访问该端口的人都可以读取与操作平台数据。请确认部署环境处于可信隔离网络，并知悉该操作会立即生效。",
    };
  }
  if (key === "approval_mode" && !next) {
    return {
      key,
      next,
      title: "关闭人机协同审批？",
      description: "关闭后 C2 / WebShell / 终端等高风险操作将直接执行，不再进入审批中心。",
    };
  }
  if (key === "approval_admin_bypass" && next) {
    return {
      key,
      next,
      title: "开启管理员免审批？",
      description: "开启后 admin 执行高危操作将跳过审批流程，审计仍会记录操作，但不再有人工二次确认。",
    };
  }
  if ((key === "c2_enabled" || key === "webshell_enabled" || key === "terminal_enabled") && next) {
    const label = key === "c2_enabled" ? "C2 框架" : key === "webshell_enabled" ? "WebShell" : "终端";
    return {
      key,
      next,
      title: `启用${label}？`,
      description: `${label}属于高风险能力，请确认当前操作在已授权范围内，并已配置审批策略（人机协同审批）。启用后侧边栏将出现对应入口。`,
    };
  }
  return null;
}

interface SettingsForm {
  max_concurrent_scans: number;
  default_profile: string;
  timeout_seconds: number;
  llm_provider: string;
  llm_model: string;
  llm_base_url: string;
  ai_mode: string;
}

function formFromSettings(settings: SystemSettings): SettingsForm {
  return {
    max_concurrent_scans: Number(settings.max_concurrent_scans ?? DEFAULT_SETTINGS.max_concurrent_scans),
    default_profile: settings.default_profile || DEFAULT_SETTINGS.default_profile,
    timeout_seconds: Number(settings.timeout_seconds ?? DEFAULT_SETTINGS.timeout_seconds),
    llm_provider: settings.llm_provider || "",
    llm_model: settings.llm_model || "",
    llm_base_url: settings.llm_base_url || "",
    ai_mode: settings.ai_mode || DEFAULT_SETTINGS.ai_mode,
  };
}

export function SettingsPage() {
  const { user } = useAuth();
  const { settings: globalSettings, reload: reloadGlobal } = useSettings();
  const canWrite = user?.role === "admin";

  const { data, loading, error, reload } = useAsyncData<SettingsBundle>(async () => {
    const [settings, storage, health, tools] = await Promise.all([
      api<SystemSettings>("/settings"),
      api<StorageInfo>("/storage/info"),
      api<HealthInfo>("/health"),
      api<ToolsStatus>("/tools/status"),
    ]);
    return { settings, storage, health, tools };
  }, []);

  const [settings, setSettings] = useState<SystemSettings>(DEFAULT_SETTINGS);
  const [form, setForm] = useState<SettingsForm>(formFromSettings(DEFAULT_SETTINGS));
  const [apiKey, setApiKey] = useState("");
  const [savingSection, setSavingSection] = useState<"scan" | "ai" | null>(null);
  const [busyKey, setBusyKey] = useState<ToggleKey | null>(null);
  const [pendingConfirm, setPendingConfirm] = useState<DangerousConfirm | null>(null);

  useEffect(() => {
    if (!data?.settings) return;
    const merged = { ...DEFAULT_SETTINGS, ...data.settings };
    setSettings(merged);
    setForm(formFromSettings(merged));
    setApiKey("");
  }, [data]);

  // 设置被其它页面/保存动作刷新时同步只读展示值（表单以页面数据为准）。
  useEffect(() => {
    setSettings((prev) => ({ ...prev, ...globalSettings }));
  }, [globalSettings]);

  const providerValue = form.llm_provider || "none";
  const showBaseUrl = form.llm_provider !== "" && form.llm_provider !== "mock";
  const tools = data?.tools;
  const toolList = useMemo(() => {
    const list = [...(tools?.tools ?? [])];
    return list.sort((a, b) => Number(b.available) - Number(a.available) || a.name.localeCompare(b.name));
  }, [tools]);

  const saveSection = async (section: "scan" | "ai", body: Record<string, unknown>, successMessage: string) => {
    setSavingSection(section);
    try {
      await api<{ ok?: boolean }>("/settings", { method: "PUT", body });
      setSettings((prev) => ({ ...prev, ...(body as Partial<SystemSettings>) }));
      toast.success(successMessage, { description: "设置已即时生效，无需重启服务。" });
      await reloadGlobal();
    } catch (err) {
      toast.danger("保存失败", { description: errorMessage(err) });
    } finally {
      setSavingSection(null);
    }
  };

  const saveScanSection = () =>
    saveSection(
      "scan",
      {
        max_concurrent_scans: form.max_concurrent_scans,
        default_profile: form.default_profile,
        timeout_seconds: form.timeout_seconds,
      },
      "扫描配置已保存",
    );

  const saveAiSection = () => {
    const body: Record<string, unknown> = {
      llm_provider: form.llm_provider,
      llm_model: form.llm_model.trim(),
      llm_base_url: form.llm_base_url.trim(),
      ai_mode: form.ai_mode,
    };
    // Key 只在用户填写时提交：留空 = 不修改（后端 GET 会明文返回已保存 Key，禁止回显）。
    if (apiKey.trim()) body.llm_api_key = apiKey.trim();
    void saveSection("ai", body, "AI 引擎配置已保存");
  };

  const applyToggle = async (key: ToggleKey, next: boolean) => {
    setBusyKey(key);
    try {
      await api<{ ok?: boolean }>("/settings", { method: "PUT", body: { [key]: next } });
      setSettings((prev) => ({ ...prev, [key]: next }));
      toast.success(`${TOGGLES.find((item) => item.key === key)?.title ?? key}已${next ? "开启" : "关闭"}`);
      await reloadGlobal();
    } catch (err) {
      toast.danger("开关更新失败", { description: errorMessage(err) });
    } finally {
      setBusyKey(null);
    }
  };

  const requestToggle = (key: ToggleKey, next: boolean) => {
    if (!canWrite) return;
    const confirm = dangerousConfirm(key, next);
    if (confirm) {
      setPendingConfirm(confirm);
      return;
    }
    void applyToggle(key, next);
  };

  const selectProvider = (key: string) => {
    const provider = key === "none" ? "" : key;
    setForm((prev) => {
      const preset = BASE_PRESETS[provider] ?? "";
      const baseUrl = prev.llm_base_url.trim() || !preset ? prev.llm_base_url : preset;
      return { ...prev, llm_provider: provider, llm_base_url: baseUrl };
    });
  };

  const platformItems = [
    { label: "平台名称", value: "LinkSec·AutoTest AI" },
    { label: "版本", value: data?.health?.version ? `v${data.health.version}` : "—" },
    {
      label: "后端",
      value: data?.storage?.backend
        ? `${data.storage.backend}${data.health?.platform ? ` · ${data.health.platform}` : ""}`
        : (data?.health?.platform ?? "—"),
    },
    {
      label: "AI 模型",
      value:
        settings.llm_model ||
        (settings.llm_provider ? (LLM_PROVIDER_LABEL[settings.llm_provider] ?? settings.llm_provider) : "模拟模式"),
    },
    { label: "扫描引擎", value: "Kali 工具链（nmap / nuclei / nikto 等）" },
  ];

  return (
    <PageContainer>
      <PageHeader
        actions={
          <TagChip tone={canWrite ? "accent" : "default"}>
            {canWrite ? "管理员配置" : "只读（仅管理员可修改）"}
          </TagChip>
        }
        description="平台开关、AI 引擎与治理配置；保存后即时生效并同步侧边栏门控"
        title="系统设置"
      />

      {!canWrite ? (
        <div className="rounded-lg border border-warning/30 bg-warning/5 px-3 py-2 text-sm text-warning">
          当前角色（{user?.role ?? "未知"}）没有系统设置修改权限，以下配置均为只读展示。
        </div>
      ) : null}

      {error ? (
        <Panel padded={false} title="设置加载失败">
          <div className="flex flex-col items-start gap-3 px-4 py-6">
            <p className="text-sm text-danger">{error}</p>
            <Button size="sm" variant="secondary" onPress={() => void reload()}>
              <ArrowRotateLeft className="size-4" />
              重试
            </Button>
          </div>
        </Panel>
      ) : null}

      <div className="grid gap-4 xl:grid-cols-2">
        <Panel
          description="影响扫描任务调度与默认参数（后端当前为配置持久化，部分项待后端接入调度）。"
          title={
            <span className="flex items-center gap-2">
              <Gear className="size-4 text-muted" />
              扫描配置
            </span>
          }
        >
          <div className="flex flex-col gap-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <NumberField
                isDisabled={!canWrite || loading}
                maxValue={10}
                minValue={1}
                value={form.max_concurrent_scans}
                onChange={(value) =>
                  setForm((prev) => ({ ...prev, max_concurrent_scans: Number.isFinite(value) ? value : 1 }))
                }
              >
                <Label>最大并发扫描数</Label>
                <NumberField.Group>
                  <NumberField.DecrementButton />
                  <NumberField.Input />
                  <NumberField.IncrementButton />
                </NumberField.Group>
              </NumberField>
              <NumberField
                isDisabled={!canWrite || loading}
                maxValue={86400}
                minValue={30}
                value={form.timeout_seconds}
                onChange={(value) =>
                  setForm((prev) => ({ ...prev, timeout_seconds: Number.isFinite(value) ? value : 600 }))
                }
              >
                <Label>扫描超时（秒）</Label>
                <NumberField.Group>
                  <NumberField.DecrementButton />
                  <NumberField.Input />
                  <NumberField.IncrementButton />
                </NumberField.Group>
              </NumberField>
            </div>
            <Select
              isDisabled={!canWrite || loading}
              aria-label="默认扫描配置"
              selectedKey={form.default_profile}
              onSelectionChange={(key) => setForm((prev) => ({ ...prev, default_profile: String(key) }))}
            >
              <Label>默认扫描配置</Label>
              <Select.Trigger>
                <Select.Value />
                <Select.Indicator />
              </Select.Trigger>
              <Select.Popover>
                <ListBox>
                  {Object.entries(SCAN_PROFILE_LABEL).map(([key, label]) => (
                    <ListBox.Item id={key} key={key} textValue={label}>
                      {label}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                  ))}
                </ListBox>
              </Select.Popover>
            </Select>
            <div className="flex items-center gap-2">
              <Button
                isDisabled={!canWrite || loading || savingSection === "scan"}
                variant="primary"
                onPress={() => void saveScanSection()}
              >
                <FloppyDisk className="size-4" />
                {savingSection === "scan" ? "保存中…" : "保存扫描配置"}
              </Button>
              <span className="text-xs text-muted">并发数与超时由后端持久化，当前仅保存配置值。</span>
            </div>
          </div>
        </Panel>

        <Panel
          description="支持 GLM / DeepSeek / Kimi / 千问 / OpenAI / Claude；保存后即时生效，无需重启。"
          title={
            <span className="flex items-center gap-2">
              <Sparkles className="size-4 text-accent" />
              AI 引擎配置
              {settings.llm_api_key ? <TagChip tone="success">已配置 Key</TagChip> : <TagChip tone="default">模拟模式</TagChip>}
            </span>
          }
        >
          <div className="flex flex-col gap-4">
            <Select
              isDisabled={!canWrite || loading}
              aria-label="LLM 供应商"
              selectedKey={providerValue}
              onSelectionChange={(key) => selectProvider(String(key))}
            >
              <Label>LLM 供应商</Label>
              <Select.Trigger>
                <Select.Value />
                <Select.Indicator />
              </Select.Trigger>
              <Select.Popover>
                <ListBox>
                  {PROVIDER_OPTIONS.map((item) => (
                    <ListBox.Item id={item.key} key={item.key} textValue={item.label}>
                      {item.label}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                  ))}
                </ListBox>
              </Select.Popover>
            </Select>
            <div className="grid gap-4 sm:grid-cols-2">
              <TextField
                isDisabled={!canWrite || loading}
                value={form.llm_model}
                onChange={(value) => setForm((prev) => ({ ...prev, llm_model: value }))}
              >
                <Label>模型</Label>
                <Input placeholder="如 glm-4.6 / deepseek-chat / kimi-k2" />
              </TextField>
              <TextField
                isDisabled={!canWrite || loading}
                type="password"
                value={apiKey}
                onChange={setApiKey}
              >
                <Label>API Key</Label>
                <Input placeholder={settings.llm_api_key ? "已保存（留空保持不变）" : "留空使用模拟模式"} />
              </TextField>
            </div>
            {showBaseUrl ? (
              <TextField
                isDisabled={!canWrite || loading}
                value={form.llm_base_url}
                onChange={(value) => setForm((prev) => ({ ...prev, llm_base_url: value }))}
              >
                <Label>Base URL</Label>
                <Input placeholder="供应商预设自动填充，可覆盖（Anthropic 需填 OpenAI 兼容端点）" />
              </TextField>
            ) : null}
            <Select
              isDisabled={!canWrite || loading}
              aria-label="默认编排模式"
              selectedKey={form.ai_mode}
              onSelectionChange={(key) => setForm((prev) => ({ ...prev, ai_mode: String(key) }))}
            >
              <Label>默认编排模式</Label>
              <Select.Trigger>
                <Select.Value />
                <Select.Indicator />
              </Select.Trigger>
              <Select.Popover>
                <ListBox>
                  {AI_MODE_OPTIONS.map((item) => (
                    <ListBox.Item id={item.key} key={item.key} textValue={item.label}>
                      {item.label}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                  ))}
                </ListBox>
              </Select.Popover>
            </Select>
            <p className="text-xs leading-relaxed text-muted">
              也可通过环境变量 LLM_PROVIDER / LLM_MODEL / LLM_API_KEY / LLM_BASE_URL 配置。Go 后端实际消费
              llm_base_url / llm_api_key / llm_model；llm_provider 主要用于前端选择预设。
            </p>
            <div className="flex items-center gap-2">
              <Button
                isDisabled={!canWrite || loading || savingSection === "ai"}
                variant="primary"
                onPress={saveAiSection}
              >
                <FloppyDisk className="size-4" />
                {savingSection === "ai" ? "保存中…" : "保存 AI 引擎配置"}
              </Button>
              <span className="text-xs text-muted">API Key 仅在填写时更新，留空不会清除已保存的值。</span>
            </div>
          </div>
        </Panel>
      </div>

      <Panel
        description="治理开关直接影响平台安全边界与侧边栏入口，修改后即时生效。"
        title={
          <span className="flex items-center gap-2">
            <ShieldCheck className="size-4 text-muted" />
            安全治理
          </span>
        }
      >
        <div className="flex flex-col gap-4">
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
            {TOGGLES.map((item) => (
              <div className="rounded-lg border border-separator bg-default/30 px-3 py-3" key={item.key}>
                <Switch
                  isDisabled={!canWrite || busyKey === item.key}
                  isSelected={Boolean(settings[item.key])}
                  onChange={(next) => requestToggle(item.key, next)}
                >
                  <Switch.Content>
                    <Switch.Control>
                      <Switch.Thumb />
                    </Switch.Control>
                    <Label className="text-sm font-medium">{item.title}</Label>
                  </Switch.Content>
                </Switch>
                <p className="mt-1.5 text-xs leading-relaxed text-muted">{item.description}</p>
              </div>
            ))}
          </div>
          <div className="rounded-lg border border-separator px-3 py-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-sm font-medium text-foreground">存储与持久化</p>
              <TagChip tone="default">{data?.storage?.backend ?? "—"}</TagChip>
            </div>
            <p className="mt-1 break-all text-xs text-muted">
              DB 路径：<span className="mono-value text-foreground">{data?.storage?.db_path ?? "—"}</span>
            </p>
            <p className="mt-0.5 text-xs text-muted">持久化单元 {fmtNumber(data?.storage?.units ?? 0)} 个</p>
          </div>
        </div>
      </Panel>

      <Panel
        actions={
          <Button size="sm" variant="secondary" onPress={() => void reload()}>
            <ArrowRotateLeft className="size-4" />
            重新检测
          </Button>
        }
        description="工具可用性直接影响扫描阶段能否真实执行；缺失工具对应阶段会被跳过。"
        title={
          <span className="flex items-center gap-2">
            <Wrench className="size-4 text-muted" />
            可用工具状态
            {tools ? (
              <TagChip tone={tools.missing?.length ? "warning" : "success"}>
                {fmtNumber(tools.available ?? 0)}/{fmtNumber(tools.total ?? 0)} 可用
              </TagChip>
            ) : null}
          </span>
        }
      >
        {loading ? (
          <p className="text-sm text-muted">检测中…</p>
        ) : toolList.length ? (
          <div className="flex flex-col gap-3">
            <div className="flex flex-wrap gap-2">
              {toolList.map((tool) => (
                <span
                  className="flex items-center gap-2 rounded-lg border border-separator bg-default/40 px-2.5 py-1.5 text-xs"
                  key={tool.name}
                  title={tool.desc ?? tool.name}
                >
                  <span
                    aria-hidden="true"
                    className={`size-1.5 rounded-full ${tool.available ? "bg-success" : "bg-danger"}`}
                  />
                  <span className={tool.available ? "text-foreground" : "text-muted"}>{tool.title ?? tool.name}</span>
                  {tool.version ? (
                    <span className="mono-value hidden max-w-40 truncate text-[10px] text-muted xl:inline">
                      {tool.version}
                    </span>
                  ) : null}
                </span>
              ))}
            </div>
            {tools?.missing?.length ? (
              <p className="text-xs text-warning">缺失工具：{tools.missing.join("、")}（可在「工具巡检」页查看安装方式）</p>
            ) : (
              <p className="text-xs text-muted">全部工具可用。</p>
            )}
          </div>
        ) : (
          <p className="text-sm text-muted">工具状态加载失败</p>
        )}
      </Panel>

      <Panel
        description="运行时信息来自健康检查与存储信息接口。"
        title={
          <span className="flex items-center gap-2">
            <Cpu className="size-4 text-muted" />
            平台信息
          </span>
        }
      >
        <DetailList columns={3} items={platformItems} />
      </Panel>

      <ConfirmDialog
        confirmLabel={pendingConfirm?.next ? "确认开启" : "确认关闭"}
        description={pendingConfirm?.description ?? ""}
        isOpen={Boolean(pendingConfirm)}
        isPending={busyKey === pendingConfirm?.key}
        title={pendingConfirm?.title ?? ""}
        tone="danger"
        onOpenChange={(open) => {
          if (!open) setPendingConfirm(null);
        }}
        onConfirm={() => {
          if (!pendingConfirm) return;
          const current = pendingConfirm;
          setPendingConfirm(null);
          void applyToggle(current.key, current.next);
        }}
      />
    </PageContainer>
  );
}
