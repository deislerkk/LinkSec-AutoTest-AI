import { useMemo, useState } from "react";
import {
  Button,
  Input,
  Label,
  ListBox,
  Select,
  TextField,
  toast,
} from "@heroui/react";
import { ListCheck, Plus, TriangleExclamation } from "@gravity-ui/icons";

import {
  DataTable,
  Mono,
  ModalShell,
  PageContainer,
  PageHeader,
  Panel,
  StatusChip,
  TagChip,
} from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { TASK_STATUS_LABEL } from "@/lib/labels";
import { useAuth } from "@/lib/auth";
import { fmtDateTime, truncate } from "@/lib/format";
import { useAsyncData } from "@/lib/hooks";
import { useShellData } from "@/lib/shell-data";

interface Task {
  id: string;
  name?: string;
  title?: string;
  type?: string;
  status?: string;
  result?: string;
  error?: string;
  params?: { target?: string; [key: string]: unknown };
  created_at?: string;
  updated_at?: string;
}

const TASK_TYPE_LABEL: Record<string, string> = {
  scan: "扫描",
  report: "报告",
  custom: "自定义",
  ai_analysis: "AI 分析",
  exploit: "利用",
};

const TASK_TYPE_OPTIONS = [
  { id: "scan", label: "扫描" },
  { id: "report", label: "报告" },
  { id: "custom", label: "自定义" },
];

function taskName(task: Task): string {
  return task.name || task.title || "—";
}

function taskTypeLabel(type?: string): string {
  if (!type) return "—";
  return TASK_TYPE_LABEL[type] ?? type;
}

export function TasksPage() {
  const { user } = useAuth();
  const { refresh: refreshBadges } = useShellData();
  const canWrite = user?.role !== "viewer";

  const { data, loading, error, reload } = useAsyncData<Task[]>(async () => {
    return api<Task[]>("/tasks");
  }, []);

  const rows = useMemo(
    () => [...(data ?? [])].sort((a, b) => (b.created_at ?? "").localeCompare(a.created_at ?? "")),
    [data],
  );

  const [formOpen, setFormOpen] = useState(false);
  const [name, setName] = useState("");
  const [type, setType] = useState("scan");
  const [target, setTarget] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const openForm = () => {
    setName("");
    setType("scan");
    setTarget("");
    setFormOpen(true);
  };

  const submitTask = async () => {
    const taskNameValue = name.trim();
    if (!taskNameValue) {
      toast.warning("任务名称不能为空");
      return;
    }
    setSubmitting(true);
    try {
      await api<Task>("/tasks", {
        method: "POST",
        body: { name: taskNameValue, type, params: { target: target.trim() } },
      });
      toast.success("任务已创建", {
        description: "任务仅登记，当前后端无自动执行器。",
      });
      setFormOpen(false);
      void reload(true);
      void refreshBadges();
    } catch (err) {
      toast.danger("创建失败", { description: errorMessage(err) });
    } finally {
      setSubmitting(false);
    }
  };

  const columns = [
    {
      id: "name",
      header: "任务名称",
      isRowHeader: true,
      cell: (row: Task) => (
        <div className="min-w-0">
          <p className="truncate text-sm font-medium text-foreground">{taskName(row)}</p>
          {row.params?.target ? (
            <p className="mt-0.5 text-xs text-muted">目标：{row.params.target}</p>
          ) : null}
        </div>
      ),
    },
    {
      id: "type",
      header: "类型",
      cell: (row: Task) => <TagChip>{taskTypeLabel(row.type)}</TagChip>,
    },
    {
      id: "status",
      header: "状态",
      cell: (row: Task) => (
        <StatusChip
          label={TASK_STATUS_LABEL[row.status ?? ""] ?? row.status ?? "—"}
          status={row.status}
        />
      ),
    },
    {
      id: "result",
      header: "结果",
      cell: (row: Task) => (
        <span className="block max-w-[280px] truncate text-xs text-muted" title={row.result || row.error}>
          {truncate(row.result || row.error, 80) || "—"}
        </span>
      ),
    },
    {
      id: "created_at",
      header: "创建时间",
      cell: (row: Task) => (
        <span className="tabular text-xs text-muted">{fmtDateTime(row.created_at)}</span>
      ),
    },
  ];

  return (
    <PageContainer>
      <PageHeader
        actions={
          canWrite ? (
            <Button variant="primary" onPress={openForm}>
              <Plus className="size-4" />
              新建任务
            </Button>
          ) : undefined
        }
        description="自动化渗透任务登记与状态跟踪"
        title="任务管理"
      />

      <div className="flex items-start gap-2 rounded-xl border border-border bg-surface px-4 py-3 text-sm text-foreground shadow-surface">
        <TriangleExclamation className="mt-0.5 size-4 shrink-0 text-warning" />
        <div className="space-y-1">
          <p>任务仅登记，不会自动执行；当前后端没有任务执行器，状态不会自行推进。</p>
          <p className="text-muted">执行扫描请前往「扫描任务」页配置并启动。</p>
        </div>
      </div>

      <Panel
        description={loading ? "正在同步任务…" : `共 ${rows.length} 条任务`}
        padded={false}
        title={
          <span className="flex items-center gap-2">
            <ListCheck className="size-4 text-accent" />
            任务清单
          </span>
        }
      >
        <DataTable
          ariaLabel="任务清单"
          columns={columns}
          empty={{
            icon: <ListCheck className="size-5" />,
            title: "暂无任务",
            hint: "点击「新建任务」登记一条任务。",
            action: canWrite ? (
              <Button size="sm" variant="secondary" onPress={openForm}>
                新建任务
              </Button>
            ) : undefined,
          }}
          error={error}
          getRowId={(row) => row.id}
          isLoading={loading}
          onRetry={() => void reload()}
          rows={rows}
        />
      </Panel>

      <ModalShell
        footer={
          <>
            <Button slot="close" variant="tertiary">
              取消
            </Button>
            <Button isDisabled={submitting} variant="primary" onPress={() => void submitTask()}>
              创建任务
            </Button>
          </>
        }
        isOpen={formOpen}
        onOpenChange={setFormOpen}
        title="新建任务"
      >
        <div className="flex flex-col gap-4">
          <TextField isRequired value={name} onChange={setName}>
            <Label>任务名称</Label>
            <Input placeholder="如：每日自动扫描" />
          </TextField>
          <div className="grid gap-4 sm:grid-cols-2">
            <Select
              aria-label="任务类型"
              selectedKey={type}
              onSelectionChange={(key) => setType(String(key))}
            >
              <Label>类型</Label>
              <Select.Trigger>
                <Select.Value />
                <Select.Indicator />
              </Select.Trigger>
              <Select.Popover>
                <ListBox>
                  {TASK_TYPE_OPTIONS.map((item) => (
                    <ListBox.Item id={item.id} key={item.id} textValue={item.label}>
                      {item.label}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                  ))}
                </ListBox>
              </Select.Popover>
            </Select>
            <TextField value={target} onChange={setTarget}>
              <Label>目标（扫描类）</Label>
              <Input placeholder="192.168.1.0/24" />
            </TextField>
          </div>
          <p className="text-xs text-muted">
            目标仅作为 <Mono>params.target</Mono> 登记；任务不会自动发起扫描。
          </p>
        </div>
      </ModalShell>
    </PageContainer>
  );
}
