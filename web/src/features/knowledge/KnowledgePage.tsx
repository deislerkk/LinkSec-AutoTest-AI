import { useMemo, useState } from "react";
import {
  Alert,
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
import { BookOpen, Plus, TrashBin, Eye } from "@gravity-ui/icons";

import {
  ConfirmDialog,
  EmptyState,
  ErrorState,
  LoadingBlock,
  ModalShell,
  PageContainer,
  PageHeader,
  SearchInput,
  TagChip,
} from "@/components/ui";
import { api, ApiError, errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { fmtDate } from "@/lib/format";
import { useAsyncData } from "@/lib/hooks";

type Tone = "accent" | "default" | "success" | "warning" | "danger";

const CATEGORY_OPTIONS = [
  { id: "漏洞利用", label: "漏洞利用" },
  { id: "防御技术", label: "防御技术" },
  { id: "工具使用", label: "工具使用" },
  { id: "报告模板", label: "报告模板" },
];

const CATEGORY_TONE: Record<string, Tone> = {
  漏洞利用: "danger",
  防御技术: "success",
  工具使用: "accent",
  报告模板: "default",
};

interface Knowledge {
  id: string;
  title: string;
  content?: string;
  category?: string;
  tags?: string[];
  source?: string;
  created_at?: string;
  updated_at?: string;
}

interface KnowledgeForm {
  title: string;
  category: string;
  source: string;
  content: string;
  tags: string;
}

const EMPTY_FORM: KnowledgeForm = {
  title: "",
  category: "漏洞利用",
  source: "手动录入",
  content: "",
  tags: "",
};

function splitTags(value: string): string[] {
  return value
    .split(",")
    .map((tag) => tag.trim())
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

export function KnowledgePage() {
  const { user } = useAuth();
  const role = user?.role ?? "viewer";
  const canWrite = role === "admin" || role === "operator";

  const [query, setQuery] = useState("");
  const [searching, setSearching] = useState(false);
  const [results, setResults] = useState<Knowledge[] | null>(null);
  const [searchForbidden, setSearchForbidden] = useState(false);

  const [addOpen, setAddOpen] = useState(false);
  const [form, setForm] = useState<KnowledgeForm>(EMPTY_FORM);
  const [submitting, setSubmitting] = useState(false);

  const [detail, setDetail] = useState<Knowledge | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Knowledge | null>(null);
  const [deleting, setDeleting] = useState(false);

  const { data, loading, error, reload } = useAsyncData<Knowledge[]>(
    () => api<Knowledge[]>("/knowledge"),
    [],
  );

  const sortedKnowledge = useMemo(
    () =>
      [...(data ?? [])].sort((a, b) =>
        (b.created_at ?? "").localeCompare(a.created_at ?? ""),
      ),
    [data],
  );

  const visibleKnowledge = results ?? sortedKnowledge;

  const runSearch = async () => {
    const keyword = query.trim();
    if (!keyword) {
      setResults(null);
      setSearchForbidden(false);
      return;
    }
    setSearching(true);
    setSearchForbidden(false);
    try {
      const response = await api<Knowledge[] | { items?: Knowledge[]; total?: number }>(
        "/knowledge/search",
        { method: "POST", body: { q: keyword } },
      );
      setResults(Array.isArray(response) ? response : (response.items ?? []));
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        setSearchForbidden(true);
        setResults(null);
      } else {
        toast.danger("搜索失败", { description: errorMessage(err) });
      }
    } finally {
      setSearching(false);
    }
  };

  const resetSearch = () => {
    setQuery("");
    setResults(null);
    setSearchForbidden(false);
  };

  const openAdd = () => {
    setForm(EMPTY_FORM);
    setAddOpen(true);
  };

  const submitAdd = async () => {
    const title = form.title.trim();
    if (!title) {
      toast.warning("标题不能为空");
      return;
    }
    setSubmitting(true);
    try {
      await api("/knowledge", {
        method: "POST",
        body: {
          title,
          category: form.category,
          source: form.source.trim() || "手动录入",
          content: form.content,
          tags: splitTags(form.tags),
        },
      });
      toast.success("已添加");
      setAddOpen(false);
      await reload(true);
    } catch (err) {
      toast.danger("添加失败", { description: errorMessage(err) });
    } finally {
      setSubmitting(false);
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await api(`/knowledge/${encodeURIComponent(deleteTarget.id)}`, { method: "DELETE" });
      toast.success("已删除");
      if (detail?.id === deleteTarget.id) setDetail(null);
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
              添加知识
            </Button>
          ) : undefined
        }
        description="渗透测试知识沉淀与检索，支持按关键字搜索标题、内容与标签"
        title="知识库"
      />

      <div className="flex flex-wrap items-center gap-2">
        <SearchInput
          ariaLabel="搜索知识库"
          className="w-full sm:w-80"
          placeholder="搜索知识库…"
          value={query}
          onChange={setQuery}
        />
        <Button isDisabled={searching} variant="secondary" onPress={() => void runSearch()}>
          {searching ? "搜索中…" : "搜索"}
        </Button>
        {results !== null ? (
          <Button variant="tertiary" onPress={resetSearch}>
            重置列表
          </Button>
        ) : null}
        <span className="text-xs text-muted">
          {results !== null ? `搜索结果 ${results.length} 条` : `共 ${sortedKnowledge.length} 条知识`}
        </span>
      </div>

      {searchForbidden ? (
        <Alert status="warning">
          <Alert.Indicator />
          <Alert.Content>
            <Alert.Title>当前角色无搜索权限</Alert.Title>
            <Alert.Description>
              后端把知识搜索按写操作校验（需要知识库写权限），观察员角色无法搜索，可浏览全部知识。
            </Alert.Description>
          </Alert.Content>
        </Alert>
      ) : null}

      {loading ? (
        <LoadingBlock label="正在加载知识库…" />
      ) : error ? (
        <ErrorState message={error} onRetry={() => void reload()} />
      ) : visibleKnowledge.length === 0 ? (
        <EmptyState
          action={
            canWrite ? (
              <Button size="sm" variant="secondary" onPress={openAdd}>
                <Plus className="size-4" />
                添加知识
              </Button>
            ) : undefined
          }
          hint={
            results !== null
              ? "没有匹配的知识条目，可尝试其他关键字或重置搜索。"
              : "沉淀漏洞处置经验、工具用法与报告模板，方便团队检索复用。"
          }
          icon={<BookOpen className="size-5" />}
          title={results !== null ? "未找到匹配的知识" : "暂无知识记录"}
        />
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {visibleKnowledge.map((item) => (
            <Card
              className="gap-0 rounded-xl border border-separator p-0 shadow-surface"
              key={item.id}
            >
              <Card.Header className="px-4 pb-0 pt-4">
                <div className="flex items-start justify-between gap-2">
                  <Card.Title className="line-clamp-2 text-sm font-medium leading-snug text-foreground">
                    {item.title || "未命名知识"}
                  </Card.Title>
                  <TagChip tone={CATEGORY_TONE[item.category ?? ""] ?? "default"}>
                    {item.category || "未分类"}
                  </TagChip>
                </div>
              </Card.Header>
              <Card.Content className="px-4 py-3">
                <p className="line-clamp-2 whitespace-pre-line text-sm leading-relaxed text-muted">
                  {item.content || "暂无内容"}
                </p>
              </Card.Content>
              <Card.Footer className="mt-auto flex flex-wrap items-center gap-2 border-t border-separator px-4 py-2.5">
                <div className="flex min-w-0 flex-wrap items-center gap-1">
                  {(item.tags ?? []).length > 0 ? (
                    (item.tags ?? []).slice(0, 3).map((tag) => <TagChip key={tag}>{tag}</TagChip>)
                  ) : (
                    <span className="text-xs text-muted">无标签</span>
                  )}
                </div>
                <span className="ml-auto text-xs text-muted">{fmtDate(item.created_at)}</span>
                <Button size="sm" variant="secondary" onPress={() => setDetail(item)}>
                  <Eye className="size-3.5" />
                  查看
                </Button>
                {canWrite ? (
                  <Button
                    className="text-danger"
                    size="sm"
                    variant="tertiary"
                    onPress={() => setDeleteTarget(item)}
                  >
                    <TrashBin className="size-3.5" />
                    删除
                  </Button>
                ) : null}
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
              {submitting ? "添加中…" : "添加"}
            </Button>
          </>
        }
        isOpen={addOpen}
        onOpenChange={setAddOpen}
        size="lg"
        title="添加知识"
      >
        <div className="flex flex-col gap-4">
          <TextField
            isRequired
            value={form.title}
            onChange={(value) => setForm((previous) => ({ ...previous, title: value }))}
          >
            <Label>标题</Label>
            <Input placeholder="知识标题" />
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
              value={form.source}
              onChange={(value) => setForm((previous) => ({ ...previous, source: value }))}
            >
              <Label>来源</Label>
              <Input placeholder="如 手动录入" />
            </TextField>
          </div>
          <TextField
            value={form.content}
            onChange={(value) => setForm((previous) => ({ ...previous, content: value }))}
          >
            <Label>内容</Label>
            <TextArea className="w-full" placeholder="知识内容…" rows={7} />
          </TextField>
          <TextField
            value={form.tags}
            onChange={(value) => setForm((previous) => ({ ...previous, tags: value }))}
          >
            <Label>标签（逗号分隔）</Label>
            <Input placeholder="CVE, RCE, Apache" />
          </TextField>
        </div>
      </ModalShell>

      <ModalShell
        footer={
          canWrite && detail ? (
            <>
              <Button variant="tertiary" onPress={() => setDetail(null)}>
                关闭
              </Button>
              <Button
                variant="danger"
                onPress={() => {
                  setDeleteTarget(detail);
                  setDetail(null);
                }}
              >
                <TrashBin className="size-4" />
                删除
              </Button>
            </>
          ) : (
            <Button variant="tertiary" onPress={() => setDetail(null)}>
              关闭
            </Button>
          )
        }
        isOpen={detail !== null}
        onOpenChange={(open) => {
          if (!open) setDetail(null);
        }}
        size="lg"
        title={detail?.title ?? "知识详情"}
        description={
          detail
            ? `${detail.category || "未分类"} · 来源：${detail.source || "—"} · ${fmtDate(detail.created_at)}`
            : undefined
        }
      >
        {detail ? (
          <div className="flex flex-col gap-4">
            <div className="max-h-[45vh] overflow-y-auto whitespace-pre-wrap rounded-lg border border-separator bg-default/40 p-3 text-sm leading-relaxed text-foreground">
              {detail.content || "暂无内容"}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              {(detail.tags ?? []).length > 0 ? (
                (detail.tags ?? []).map((tag) => <TagChip key={tag}>{tag}</TagChip>)
              ) : (
                <span className="text-xs text-muted">无标签</span>
              )}
            </div>
          </div>
        ) : null}
      </ModalShell>

      <ConfirmDialog
        confirmLabel="删除"
        description={
          deleteTarget
            ? `确认删除？「${deleteTarget.title}」的知识记录将被移除。`
            : ""
        }
        isOpen={deleteTarget !== null}
        isPending={deleting}
        onConfirm={() => void confirmDelete()}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title="删除知识"
        tone="danger"
      />
    </PageContainer>
  );
}
