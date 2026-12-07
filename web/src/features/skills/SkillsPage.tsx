import { useMemo, useState } from "react";
import {
  Button,
  Card,
  Input,
  Label,
  ListBox,
  Select,
  TextArea,
  TextField,
  toast,
} from "@heroui/react";
import { CirclePlay, Plus, Puzzle, TrashBin } from "@gravity-ui/icons";

import {
  ConfirmDialog,
  EmptyState,
  ErrorState,
  LoadingBlock,
  ModalShell,
  PageContainer,
  PageHeader,
  TagChip,
} from "@/components/ui";
import { api, ApiError, errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { fmtDate } from "@/lib/format";
import { useAsyncData } from "@/lib/hooks";

const CATEGORY_OPTIONS = [
  { id: "信息收集", label: "信息收集" },
  { id: "漏洞利用", label: "漏洞利用" },
  { id: "权限提升", label: "权限提升" },
  { id: "横向移动", label: "横向移动" },
  { id: "痕迹清除", label: "痕迹清除" },
];

interface Skill {
  id: string;
  name: string;
  description?: string;
  category?: string;
  tools?: string[];
  steps?: unknown[];
  enabled?: boolean;
  created_at?: string;
}

interface SkillForm {
  name: string;
  category: string;
  tools: string;
  description: string;
}

const EMPTY_FORM: SkillForm = {
  name: "",
  category: "信息收集",
  tools: "",
  description: "",
};

function splitTools(value: string): string[] {
  return value
    .split(",")
    .map((tool) => tool.trim())
    .filter(Boolean);
}

function SelectControl<T extends string>({
  label,
  value,
  onChange,
  options,
  className,
}: {
  label: string;
  value: T;
  onChange: (value: T) => void;
  options: ReadonlyArray<{ id: string; label: string }>;
  className?: string;
}) {
  return (
    <Select
      aria-label={label}
      className={className ?? "w-full"}
      selectedKey={value}
      onSelectionChange={(key) => onChange(String(key) as T)}
    >
      <Select.Trigger>
        <Select.Value />
        <Select.Indicator />
      </Select.Trigger>
      <Select.Popover>
        <ListBox>
          {options.map((option) => (
            <ListBox.Item id={option.id} key={option.id} textValue={option.label}>
              {option.label}
              <ListBox.ItemIndicator />
            </ListBox.Item>
          ))}
        </ListBox>
      </Select.Popover>
    </Select>
  );
}

export function SkillsPage() {
  const { user } = useAuth();
  const role = user?.role ?? "viewer";
  const canWrite = role === "admin" || role === "operator";

  const [addOpen, setAddOpen] = useState(false);
  const [form, setForm] = useState<SkillForm>(EMPTY_FORM);
  const [submitting, setSubmitting] = useState(false);

  const [execSkill, setExecSkill] = useState<Skill | null>(null);
  const [execTarget, setExecTarget] = useState("");
  const [executing, setExecuting] = useState(false);
  const [result, setResult] = useState<{ name: string; text: string } | null>(null);

  const [deleteTarget, setDeleteTarget] = useState<Skill | null>(null);
  const [deleting, setDeleting] = useState(false);

  const { data, loading, error, reload } = useAsyncData<Skill[]>(
    () => api<Skill[]>("/skills"),
    [],
  );

  const sortedSkills = useMemo(
    () =>
      [...(data ?? [])].sort((a, b) =>
        (b.created_at ?? "").localeCompare(a.created_at ?? ""),
      ),
    [data],
  );

  const openAdd = () => {
    setForm(EMPTY_FORM);
    setAddOpen(true);
  };

  const submitAdd = async () => {
    const name = form.name.trim();
    if (!name) {
      toast.warning("名称不能为空");
      return;
    }
    setSubmitting(true);
    try {
      await api("/skills", {
        method: "POST",
        body: {
          name,
          category: form.category,
          description: form.description,
          tools: splitTools(form.tools),
          steps: [],
        },
      });
      toast.success("技能包已创建");
      setAddOpen(false);
      await reload(true);
    } catch (err) {
      toast.danger("创建失败", { description: errorMessage(err) });
    } finally {
      setSubmitting(false);
    }
  };

  const openExecute = (skill: Skill) => {
    setExecTarget("");
    setExecSkill(skill);
  };

  const runExecute = async () => {
    if (!execSkill) return;
    const target = execTarget.trim();
    if (!target) {
      toast.warning("目标不能为空");
      return;
    }
    setExecuting(true);
    try {
      const response = await api<{ ok?: boolean; skill?: string; analysis?: string }>(
        `/skills/${encodeURIComponent(execSkill.id)}/execute`,
        { method: "POST", body: { target } },
      );
      if (response?.analysis) {
        setResult({ name: execSkill.name, text: response.analysis });
        setExecSkill(null);
        toast.success("技能执行完成");
      } else {
        setExecSkill(null);
        toast.warning("技能执行已提交", {
          description: "当前后端技能执行为占位实现，仅记录执行审计，暂无 AI 分析结果。",
        });
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 202) {
        setExecSkill(null);
        toast.warning("已提交审批", { description: "等待管理员在审批中心处理。" });
      } else {
        toast.danger("执行失败", { description: errorMessage(err) });
      }
    } finally {
      setExecuting(false);
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await api(`/skills/${encodeURIComponent(deleteTarget.id)}`, { method: "DELETE" });
      toast.success("已删除");
      setDeleteTarget(null);
      await reload(true);
    } catch (err) {
      toast.danger("删除失败", { description: errorMessage(err) });
    } finally {
      setDeleting(false);
    }
  };

  return (
    <PageContainer>
      <PageHeader
        actions={
          canWrite ? (
            <Button variant="primary" onPress={openAdd}>
              <Plus className="size-4" />
              新建技能
            </Button>
          ) : undefined
        }
        description="AI 驱动的自动化渗透技能管理，执行动作会写入审计并受审批门控"
        title="技能包"
      />

      {loading ? (
        <LoadingBlock label="正在加载技能包…" />
      ) : error ? (
        <ErrorState message={error} onRetry={() => void reload()} />
      ) : sortedSkills.length === 0 ? (
        <EmptyState
          action={
            canWrite ? (
              <Button size="sm" variant="secondary" onPress={openAdd}>
                <Plus className="size-4" />
                新建技能
              </Button>
            ) : undefined
          }
          hint="把可复用的渗透步骤沉淀为技能包，执行时由 AI 按目标生成分析结论。"
          icon={<Puzzle className="size-5" />}
          title="暂无技能包"
        />
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {sortedSkills.map((skill) => (
            <Card className="gap-0 rounded-xl border border-separator p-0 shadow-surface" key={skill.id}>
              <Card.Header className="px-4 pb-0 pt-4">
                <div className="flex items-start justify-between gap-2">
                  <Card.Title className="line-clamp-2 text-sm font-medium leading-snug text-foreground">
                    {skill.name || "未命名技能"}
                  </Card.Title>
                  <TagChip tone="accent">{skill.category || "未分类"}</TagChip>
                </div>
              </Card.Header>
              <Card.Content className="px-4 py-3">
                <p className="line-clamp-2 text-sm leading-relaxed text-muted">
                  {skill.description || "暂无描述"}
                </p>
                <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted">
                  <span className="min-w-0 truncate">
                    工具：{(skill.tools ?? []).join("、") || "—"}
                  </span>
                  <span>{(skill.steps ?? []).length} 个步骤</span>
                </div>
              </Card.Content>
              <Card.Footer className="mt-auto flex flex-wrap items-center gap-2 border-t border-separator px-4 py-2.5">
                <span className="text-xs text-muted">{fmtDate(skill.created_at)}</span>
                <div className="ml-auto flex items-center gap-2">
                  <Button size="sm" variant="secondary" onPress={() => openExecute(skill)}>
                    <CirclePlay className="size-3.5" />
                    执行
                  </Button>
                  {canWrite ? (
                    <Button
                      className="text-danger"
                      size="sm"
                      variant="tertiary"
                      onPress={() => setDeleteTarget(skill)}
                    >
                      <TrashBin className="size-3.5" />
                      删除
                    </Button>
                  ) : null}
                </div>
              </Card.Footer>
            </Card>
          ))}
        </div>
      )}

      <ModalShell
        footer={
          <>
            <Button isDisabled={submitting} variant="tertiary" onPress={() => setAddOpen(false)}>
              取消
            </Button>
            <Button isDisabled={submitting} variant="primary" onPress={() => void submitAdd()}>
              {submitting ? "创建中…" : "创建"}
            </Button>
          </>
        }
        isOpen={addOpen}
        onOpenChange={setAddOpen}
        size="lg"
        title="新建技能包"
      >
        <div className="flex flex-col gap-4">
          <TextField
            isRequired
            value={form.name}
            onChange={(value) => setForm((previous) => ({ ...previous, name: value }))}
          >
            <Label>技能名称</Label>
            <Input placeholder="如：SQL 注入检测与利用" />
          </TextField>
          <div className="grid gap-4 sm:grid-cols-2">
            <SelectControl
              className="w-full"
              label="分类"
              options={CATEGORY_OPTIONS}
              value={form.category}
              onChange={(value) => setForm((previous) => ({ ...previous, category: value }))}
            />
            <TextField
              value={form.tools}
              onChange={(value) => setForm((previous) => ({ ...previous, tools: value }))}
            >
              <Label>工具（逗号分隔）</Label>
              <Input placeholder="nmap,sqlmap" />
            </TextField>
          </div>
          <TextField
            value={form.description}
            onChange={(value) => setForm((previous) => ({ ...previous, description: value }))}
          >
            <Label>描述</Label>
            <TextArea className="w-full" placeholder="技能描述…" rows={4} />
          </TextField>
        </div>
      </ModalShell>

      <ModalShell
        footer={
          <>
            <Button isDisabled={executing} variant="tertiary" onPress={() => setExecSkill(null)}>
              取消
            </Button>
            <Button isDisabled={executing} variant="primary" onPress={() => void runExecute()}>
              {executing ? "执行中…" : "执行"}
            </Button>
          </>
        }
        isOpen={execSkill !== null}
        onOpenChange={(open) => {
          if (!open) setExecSkill(null);
        }}
        title="执行技能包"
        description={execSkill?.name}
      >
        <div className="flex flex-col gap-3">
          <TextField
            isRequired
            value={execTarget}
            onChange={setExecTarget}
          >
            <Label>目标</Label>
            <Input placeholder="目标 IP 或 URL" />
          </TextField>
          <p className="text-xs text-muted">
            执行属于高危动作：审批模式开启时会提交审批单；当前 Go 后端技能执行为占位实现，仅记录审计。
          </p>
        </div>
      </ModalShell>

      <ModalShell
        footer={
          <Button variant="tertiary" onPress={() => setResult(null)}>
            关闭
          </Button>
        }
        isOpen={result !== null}
        onOpenChange={(open) => {
          if (!open) setResult(null);
        }}
        size="lg"
        title="技能执行结果"
        description={result?.name}
      >
        <div className="max-h-[50vh] overflow-y-auto whitespace-pre-wrap rounded-lg border border-separator bg-default/40 p-3 text-sm leading-relaxed text-foreground">
          {result?.text}
        </div>
      </ModalShell>

      <ConfirmDialog
        confirmLabel="删除"
        description={
          deleteTarget
            ? `确认删除？「${deleteTarget.name}」的技能包将被移除。`
            : ""
        }
        isOpen={deleteTarget !== null}
        isPending={deleting}
        onConfirm={() => void confirmDelete()}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title="删除技能包"
        tone="danger"
      />
    </PageContainer>
  );
}
