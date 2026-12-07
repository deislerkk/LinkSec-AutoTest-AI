import { useCallback, useEffect, useRef, useState } from "react";
import { Button, Radio, RadioGroup, TextArea, TextField } from "@heroui/react";
import {
  ArrowRotateLeft,
  FaceRobot,
  PaperPlane,
  Sparkles,
  TriangleExclamation,
} from "@gravity-ui/icons";
import { useLocation, useNavigate } from "react-router-dom";

import { PageContainer, PageHeader, Panel, TagChip } from "@/components/ui";
import { api, apiSilent, errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";

interface Usage {
  prompt_tokens?: number;
  completion_tokens?: number;
  total_tokens?: number;
  estimated?: boolean;
  calls?: number;
}

interface AnalyzeResponse {
  success?: boolean;
  analysis?: string;
  model?: string;
  usage?: Usage;
}

interface OrchestrateStep {
  stage?: string;
  result?: string;
}

interface OrchestratePart {
  expert?: string;
  output?: string;
}

interface OrchestrateResponse {
  success?: boolean;
  mode?: string;
  goal?: string;
  analysis?: string;
  review?: string;
  plan?: string[];
  steps?: OrchestrateStep[];
  parts?: OrchestratePart[];
  summary?: string;
  model?: string;
  usage?: Usage;
}

interface AgentToolCall {
  tool?: string;
  params?: unknown;
  result?: string;
}

interface AgentResponse {
  success?: boolean;
  iterations?: number;
  tool_calls?: AgentToolCall[];
  analysis?: string;
  error?: string;
  usage?: Usage;
}

interface VulnLite {
  name?: string;
  cve?: string;
  cvss?: number;
  host?: string;
}

type OrchestrateMode = "single" | "deep" | "plan-execute" | "supervisor";

const MODES: Array<{ value: OrchestrateMode; label: string; description: string }> = [
  { value: "single", label: "单智能体", description: "直接分析" },
  { value: "deep", label: "深度模式", description: "分析 + 自省复核" },
  { value: "plan-execute", label: "计划-执行", description: "先规划后分阶段执行" },
  { value: "supervisor", label: "监督模式", description: "多专家并行 + 汇总" },
];

const MODE_LABEL: Record<string, string> = {
  single: "单智能体",
  deep: "深度模式",
  "plan-execute": "计划-执行",
  supervisor: "监督模式",
};

const QUICK_PROMPTS: Array<{ label: string; prompt: string }> = [
  { label: "攻击路径分析", prompt: "分析当前所有严重漏洞的攻击路径和利用可行性" },
  { label: "修复优先级", prompt: "按优先级列出所有漏洞的修复建议和时间规划" },
  { label: "横向移动分析", prompt: "分析内网横向移动的可能路径和关键跳板主机" },
  { label: "生成摘要报告", prompt: "生成本次渗透测试的执行摘要报告" },
  { label: "攻击链评估", prompt: "评估当前发现的漏洞是否存在可被利用的攻击链" },
];

/** 总览页快捷入口传入的标签 → 完整提示词（旧版 aiQuick 语义）。 */
const ENTRY_PROMPTS: Record<string, string> = {
  漏洞解析: "详细解析当前发现的严重漏洞，包括技术原理和利用方式",
  利用链分析: "分析当前环境中可能的完整攻击链，从初始突破到横向移动",
  修复建议: "按紧急程度提供所有漏洞的修复建议和优先级排序",
  横向路径: "分析内网横向移动的可能路径和关键跳板主机",
  攻击路径分析: "分析当前所有严重漏洞的攻击路径和利用可行性",
  修复优先级: "按优先级列出所有漏洞的修复建议和时间规划",
  横向移动分析: "分析内网横向移动的可能路径和关键跳板主机",
  生成摘要报告: "生成本次渗透测试的执行摘要报告",
  攻击链评估: "评估当前发现的漏洞是否存在可被利用的攻击链",
};

function fmtTokens(value?: number): string {
  return value === undefined || value === null ? "—" : new Intl.NumberFormat("zh-CN").format(value);
}

function TokenUsage({ usage }: { usage?: Usage | null }) {
  if (!usage) {
    return <p className="text-xs text-muted">无用量数据</p>;
  }
  return (
    <p className="text-xs text-muted">
      Tokens：输入 <span className="tabular text-foreground">{fmtTokens(usage.prompt_tokens)}</span> / 输出{" "}
      <span className="tabular text-foreground">{fmtTokens(usage.completion_tokens)}</span> / 合计{" "}
      <span className="tabular font-medium text-foreground">{fmtTokens(usage.total_tokens)}</span>
      {usage.estimated ? "（估算）" : ""}
      {usage.calls ? ` · ${usage.calls} 次调用` : ""}
    </p>
  );
}

function ResultBox({
  children,
  empty,
  loading,
  error,
  tone = "default",
}: {
  children?: React.ReactNode;
  empty: string;
  loading?: boolean;
  error?: string | null;
  tone?: "default" | "danger";
}) {
  const hasContent = Boolean(children);
  return (
    <div
      className={`min-h-[168px] rounded-lg border px-3 py-2.5 text-sm leading-relaxed ${
        tone === "danger"
          ? "border-danger/30 bg-danger/5 text-danger"
          : "border-separator bg-default/40 text-foreground"
      }`}
    >
      {error ? (
        <span className="flex items-start gap-2">
          <TriangleExclamation className="mt-0.5 size-4 shrink-0" />
          <span className="break-words">{error}</span>
        </span>
      ) : loading ? (
        <span className="text-muted">{loading ? "运行中…" : ""}</span>
      ) : hasContent ? (
        <div className="whitespace-pre-wrap break-words">{children}</div>
      ) : (
        <span className="text-muted">{empty}</span>
      )}
    </div>
  );
}

export function AiPage() {
  const { user } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const canRun = user?.role === "admin" || user?.role === "operator";

  const conversationIdRef = useRef(`conv_${Math.random().toString(16).slice(2, 10)}`);

  // 对话分析
  const [prompt, setPrompt] = useState("");
  const [analyzing, setAnalyzing] = useState(false);
  const [analysis, setAnalysis] = useState<AnalyzeResponse | null>(null);
  const [analysisError, setAnalysisError] = useState<string | null>(null);

  // 多模式编排
  const [mode, setMode] = useState<OrchestrateMode>("single");
  const [orchGoal, setOrchGoal] = useState("");
  const [orchestrating, setOrchestrating] = useState(false);
  const [orchResult, setOrchResult] = useState<OrchestrateResponse | null>(null);
  const [orchError, setOrchError] = useState<string | null>(null);

  // Agent 工具调用
  const [agentGoal, setAgentGoal] = useState("");
  const [agentRunning, setAgentRunning] = useState(false);
  const [agentResult, setAgentResult] = useState<AgentResponse | null>(null);
  const [agentError, setAgentError] = useState<string | null>(null);

  useEffect(() => {
    const state = location.state as { prompt?: string } | null;
    const incoming = state?.prompt;
    if (!incoming) return;
    setPrompt(ENTRY_PROMPTS[incoming] ?? incoming);
    navigate(location.pathname, { replace: true, state: null });
  }, [location.pathname, location.state, navigate]);

  const buildContext = useCallback(async () => {
    const [vulns, dashboard] = await Promise.all([
      apiSilent<{ data?: VulnLite[] }>("/vulnerabilities", { query: { per_page: 100 } }),
      apiSilent<{ by_severity?: Record<string, number> }>("/dashboard"),
    ]);
    const list = vulns?.data ?? [];
    return {
      total_vulns: list.length,
      by_severity: dashboard?.by_severity ?? {},
      top_vulns: list.slice(0, 3).map((item) => ({
        name: item.name ?? "",
        cve: item.cve ?? "",
        cvss: item.cvss ?? 0,
        host: item.host ?? "",
      })),
    };
  }, []);

  const runAnalyze = async () => {
    const trimmed = prompt.trim();
    if (!trimmed) return;
    setAnalyzing(true);
    setAnalysisError(null);
    setAnalysis(null);
    try {
      const context = await buildContext();
      const result = await api<AnalyzeResponse>("/ai/analyze", {
        method: "POST",
        body: { prompt: trimmed, context, conversation_id: conversationIdRef.current },
      });
      setAnalysis(result);
    } catch (err) {
      setAnalysisError(errorMessage(err));
    } finally {
      setAnalyzing(false);
    }
  };

  const runOrchestrate = async () => {
    const trimmed = orchGoal.trim();
    if (!trimmed) return;
    setOrchestrating(true);
    setOrchError(null);
    setOrchResult(null);
    try {
      const result = await api<OrchestrateResponse>("/ai/orchestrate", {
        method: "POST",
        body: { goal: trimmed, mode, conversation_id: conversationIdRef.current },
      });
      setOrchResult(result);
    } catch (err) {
      setOrchError(errorMessage(err));
    } finally {
      setOrchestrating(false);
    }
  };

  /** 注意：与「智能体管理」的单智能体运行是两个不同功能（旧版函数重名 bug 的修正）。 */
  const runAIAgent = async () => {
    const trimmed = agentGoal.trim();
    if (!trimmed) return;
    setAgentRunning(true);
    setAgentError(null);
    setAgentResult(null);
    try {
      const result = await api<AgentResponse>("/ai/agent", {
        method: "POST",
        body: { goal: trimmed, conversation_id: conversationIdRef.current },
      });
      setAgentResult(result);
    } catch (err) {
      setAgentError(errorMessage(err));
    } finally {
      setAgentRunning(false);
    }
  };

  const orchestrateText = (() => {
    if (!orchResult) return "";
    let out = "";
    if (orchResult.analysis) out += orchResult.analysis;
    if (orchResult.review) out += `\n\n────────────\n【深度复核】\n${orchResult.review}`;
    if (orchResult.plan?.length) {
      out += `【执行计划】\n${orchResult.plan.map((step, index) => `${index + 1}. ${step}`).join("\n")}\n\n`;
      (orchResult.steps ?? []).forEach((step) => {
        out += `【阶段】${step.stage ?? "—"}\n${step.result ?? ""}\n\n`;
      });
    }
    if (orchResult.parts?.length) {
      out += orchResult.parts.map((part) => `【${part.expert ?? "专家"}】\n${part.output ?? ""}`).join("\n\n");
      out += `\n\n────────────\n【监督汇总】\n${orchResult.summary ?? ""}`;
    }
    return out.trim() || JSON.stringify(orchResult, null, 2);
  })();

  return (
    <PageContainer>
      <PageHeader
        actions={
          <TagChip tone="accent">
            会话 {conversationIdRef.current}
          </TagChip>
        }
        description="AI 漏洞分析与攻击链推理 · 多模式编排 · Agent 工具调用"
        title="AI 分析"
      />

      {!canRun ? (
        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-warning/30 bg-warning/5 px-3 py-2 text-sm text-warning">
          <TriangleExclamation className="size-4" />
          当前角色（{user?.role ?? "未知"}）没有 AI 分析执行权限（需要 report:write），页面为只读状态。
        </div>
      ) : null}

      <div className="grid gap-4 xl:grid-cols-2">
        <Panel
          description="结合当前漏洞上下文发起一次 AI 分析；无 LLM Key 时后端返回模拟结论。"
          title={
            <span className="flex items-center gap-2">
              <Sparkles className="size-4 text-accent" />
              AI 对话分析
            </span>
          }
        >
          <div className="flex flex-col gap-3">
            <TextField aria-label="分析请求" isDisabled={!canRun} value={prompt} onChange={setPrompt}>
              <TextArea
                className="min-h-[104px] w-full"
                placeholder="输入分析请求，例如：分析 CVE-2024-21762 的利用链…"
              />
            </TextField>
            <div className="flex flex-wrap items-center gap-2">
              <Button isDisabled={!canRun || analyzing || !prompt.trim()} variant="primary" onPress={() => void runAnalyze()}>
                <Sparkles className="size-4" />
                {analyzing ? "分析中…" : "AI 分析"}
              </Button>
              <Button
                isDisabled={analyzing}
                variant="secondary"
                onPress={() => {
                  setAnalysis(null);
                  setAnalysisError(null);
                }}
              >
                清空
              </Button>
              <span className="text-xs text-muted">分析结果不计入漏洞台账，需要留存请使用报告导出。</span>
            </div>
            <div className="flex flex-wrap gap-1.5 border-t border-separator pt-3">
              {QUICK_PROMPTS.map((item) => (
                <Button
                  isDisabled={!canRun}
                  key={item.label}
                  size="sm"
                  variant="tertiary"
                  onPress={() => setPrompt(item.prompt)}
                >
                  {item.label}
                </Button>
              ))}
            </div>
          </div>
        </Panel>

        <Panel
          actions={analysis?.model ? <TagChip tone="default">{analysis.model.includes("mock") ? "模拟模式" : analysis.model}</TagChip> : null}
          description={`对话 ${conversationIdRef.current}（本次请求计入该对话）`}
          title="分析结果"
        >
          <div className="flex flex-col gap-2">
            <ResultBox
              empty="等待分析请求…"
              error={analysisError}
              loading={analyzing}
            >
              {analysis?.analysis}
            </ResultBox>
            {analyzing ? <p className="text-xs text-muted">LinkSec AI 分析中…</p> : null}
            {analysis ? <TokenUsage usage={analysis.usage} /> : null}
          </div>
        </Panel>
      </div>

      <Panel
        actions={
          <TagChip tone="default">
            当前模式：{MODE_LABEL[mode]}
          </TagChip>
        }
        description="选择编排模式后输入目标；模式只改变 AI 编排策略，不会自动发起扫描。"
        title={
          <span className="flex items-center gap-2">
            <PaperPlane className="size-4 text-muted" />
            多模式 AI 编排
          </span>
        }
      >
        <div className="flex flex-col gap-3">
          <RadioGroup
            aria-label="编排模式"
            className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4"
            isDisabled={!canRun}
            value={mode}
            onChange={(value) => setMode(value as OrchestrateMode)}
          >
            {MODES.map((item) => (
              <div
                className={`rounded-lg border px-3 py-2 transition-colors ${
                  mode === item.value ? "border-accent bg-accent/5" : "border-separator bg-default/30"
                }`}
                key={item.value}
              >
                <Radio value={item.value}>
                  <Radio.Content>
                    <Radio.Control>
                      <Radio.Indicator />
                    </Radio.Control>
                    <span className="flex flex-col">
                      <span className="text-sm font-medium text-foreground">{item.label}</span>
                      <span className="text-[11px] text-muted">{item.description}</span>
                    </span>
                  </Radio.Content>
                </Radio>
              </div>
            ))}
          </RadioGroup>
          <TextField aria-label="编排目标" isDisabled={!canRun} value={orchGoal} onChange={setOrchGoal}>
            <TextArea
              className="min-h-[64px] w-full"
              placeholder="编排目标，如：对 192.168.10.0/24 实施一次完整的渗透测试评估"
            />
          </TextField>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              isDisabled={!canRun || orchestrating || !orchGoal.trim()}
              variant="primary"
              onPress={() => void runOrchestrate()}
            >
              <PaperPlane className="size-4" />
              {orchestrating ? "编排中…" : "启动编排"}
            </Button>
            <Button
              isDisabled={orchestrating}
              variant="secondary"
              onPress={() => {
                setOrchResult(null);
                setOrchError(null);
              }}
            >
              清空
            </Button>
            {orchestrating ? <span className="text-xs text-muted">[{MODE_LABEL[mode]}] 编排进行中…</span> : null}
          </div>
          <ResultBox
            empty="编排结果将在此展示…"
            error={orchError}
            loading={orchestrating}
            tone={orchError ? "danger" : "default"}
          >
            {orchResult ? (
              <>
                <span className="mb-1 block text-xs text-muted">
                  模式 {MODE_LABEL[orchResult.mode ?? mode] ?? orchResult.mode ?? mode}
                </span>
                {orchestrateText}
              </>
            ) : null}
          </ResultBox>
          {orchResult ? <TokenUsage usage={orchResult.usage} /> : null}
        </div>
      </Panel>

      <Panel
        description="Agent 会通过工具调用真实驱动扫描引擎，仅对已授权目标执行；结果同时写入审计与执行记录。"
        title={
          <span className="flex items-center gap-2">
            <FaceRobot className="size-4 text-muted" />
            Agent 工具调用
            <TagChip tone="warning">真实扫描</TagChip>
          </span>
        }
      >
        <div className="flex flex-col gap-3">
          <TextField aria-label="Agent 目标" isDisabled={!canRun} value={agentGoal} onChange={setAgentGoal}>
            <TextArea
              className="min-h-[64px] w-full"
              placeholder="Agent 目标，如：扫描 192.168.10.0/24 并评估风险（请确认目标在授权范围内）"
            />
          </TextField>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              isDisabled={!canRun || agentRunning || !agentGoal.trim()}
              variant="primary"
              onPress={() => void runAIAgent()}
            >
              <FaceRobot className="size-4" />
              {agentRunning ? "Agent 运行中…" : "启动 Agent"}
            </Button>
            <Button
              isDisabled={agentRunning}
              variant="secondary"
              onPress={() => {
                setAgentResult(null);
                setAgentError(null);
              }}
            >
              清空
            </Button>
            {agentRunning ? (
              <span className="flex items-center gap-1.5 text-xs text-muted">
                <ArrowRotateLeft className="size-3.5 animate-spin" />
                Agent 运行中…（会真实执行扫描，可能持续数十秒）
              </span>
            ) : null}
          </div>
          <div className="grid gap-3 lg:grid-cols-[1fr_1.4fr]">
            <div>
              <p className="mb-1.5 text-xs font-medium text-muted">工具调用轨迹</p>
              <div className="max-h-72 min-h-[140px] overflow-y-auto rounded-lg border border-separator bg-default/40 p-3 font-mono text-xs">
                {agentResult?.tool_calls?.length ? (
                  <div className="flex flex-col gap-2">
                    {agentResult.tool_calls.map((call, index) => (
                      <div key={`${call.tool ?? "tool"}-${index}`}>
                        <p className="text-accent">
                          {">"} {call.tool ?? "unknown"}{" "}
                          <span className="text-muted">{JSON.stringify(call.params ?? {})}</span>
                        </p>
                        <p className="pl-3 text-muted">↳ {String(call.result ?? "").slice(0, 120)}</p>
                      </div>
                    ))}
                    <p className="text-muted">
                      —— {agentResult.iterations ?? 0} 次迭代，{agentResult.tool_calls.length} 次工具调用 ——
                    </p>
                  </div>
                ) : (
                  <p className="text-muted">{agentRunning ? "执行中…" : "等待执行…"}</p>
                )}
              </div>
            </div>
            <div>
              <p className="mb-1.5 text-xs font-medium text-muted">分析结论</p>
              <div className="max-h-72 min-h-[140px] overflow-y-auto rounded-lg border border-separator bg-default/40 p-3 text-sm">
                {agentError ? (
                  <span className="flex items-start gap-2 text-danger">
                    <TriangleExclamation className="mt-0.5 size-4 shrink-0" />
                    {agentError}
                  </span>
                ) : agentResult?.analysis ? (
                  <p className="whitespace-pre-wrap break-words text-foreground">{agentResult.analysis}</p>
                ) : (
                  <p className="text-muted">{agentRunning ? "Agent 运行中…" : "Agent 结论将在此展示…"}</p>
                )}
              </div>
            </div>
          </div>
          {agentResult ? <TokenUsage usage={agentResult.usage} /> : null}
        </div>
      </Panel>

      <p className="text-center text-xs text-muted">
        无 LLM Key 时为模拟模式（结论标注“模拟模式”）；接入真实模型请在「系统设置 · AI 引擎配置」中填写供应商与 Key。
      </p>
    </PageContainer>
  );
}
