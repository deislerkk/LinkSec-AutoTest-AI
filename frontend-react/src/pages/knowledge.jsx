// 知识与技能页面组：知识库 / 技能包 / 任务管理。
import {useCallback, useEffect, useState} from "react";
import {Button, Card, Chip, Input, Label, Modal, TextField} from "@heroui/react";
import PageHeader from "../components/PageHeader";
import FormField from "../components/FormField";
import ConfirmDestructive from "../components/ConfirmDestructive";
import {IconPlus} from "../components/icons";
import {del, get, post, put} from "../api";

/* ── 知识库 ──────────────────────────────────────────────────── */
export function Knowledge({notify}) {
  const [items, setItems] = useState([]);
  const [q, setQ] = useState("");
  const load = useCallback(async () => {
    try {
      setItems(await get("/api/knowledge"));
    } catch (e) {
      notify(e.message, "danger");
    }
  }, [notify]);
  useEffect(() => {
    load();
  }, [load]);

  const search = async () => {
    try {
      const d = await post("/api/knowledge/search", {q});
      setItems(d?.items || []);
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  const create = async (d) => {
    try {
      await post("/api/knowledge", d);
      notify("知识条目已创建", "success");
      load();
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  const remove = async (id) => {
    try {
      await del(`/api/knowledge/${id}`);
      notify("知识条目已删除", "success");
      load();
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="知识库"
        subtitle="漏洞利用与修复知识沉淀"
        actions={<KnowledgeForm onCreate={create} />}
      />
      <Card className="flex items-end gap-3 p-4">
        <TextField value={q} onChange={setQ} className="min-w-64 flex-1">
          <Label>搜索关键词</Label>
          <Input placeholder="如 Log4Shell" />
        </TextField>
        <Button variant="secondary" onPress={search}>搜索知识</Button>
        <Button variant="ghost" onPress={load}>显示全部</Button>
      </Card>
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {items.map((k) => (
          <Card key={k.id} className="flex flex-col gap-2 p-4">
            <div className="flex items-center justify-between">
              <p className="text-base font-semibold text-foreground">{k.title}</p>
              <Chip color="accent" size="sm" variant="flat">{k.category}</Chip>
            </div>
            <p className="text-sm text-muted-foreground">{k.content}</p>
            <div className="flex items-center gap-2">
              {(k.tags || []).map((t) => (
                <Chip key={t} color="neutral" size="sm" variant="flat">{t}</Chip>
              ))}
              <span className="flex-1" />
              <ConfirmDestructive
                title="删除知识条目？"
                description={`将永久删除「${k.title}」。`}
                actionLabel="删除条目"
                onConfirm={() => remove(k.id)}
                trigger={<Button size="sm" variant="danger-soft">删除条目</Button>}
              />
            </div>
          </Card>
        ))}
      </div>
    </div>
  );
}

function KnowledgeForm({onCreate}) {
  const [open, setOpen] = useState(false);
  const [title, setTitle] = useState("");
  const [content, setContent] = useState("");
  const [category, setCategory] = useState("漏洞利用");
  const [tags, setTags] = useState("");
  return (
    <>
      <Button startContent={<IconPlus className="size-4" />} onPress={() => setOpen(true)}>新建条目</Button>
      <Modal isOpen={open} onOpenChange={setOpen}>
        <Modal.Backdrop><Modal.Container><Modal.Dialog>
          <Modal.CloseTrigger />
          <Modal.Header><Modal.Heading>新建知识条目</Modal.Heading></Modal.Header>
          <Modal.Body className="flex flex-col gap-4">
            <FormField label="标题" isRequired><Input value={title} onChange={setTitle} placeholder="如 Log4Shell 应急手册" /></FormField>
            <FormField label="内容"><Input value={content} onChange={setContent} placeholder="检测与修复要点" /></FormField>
            <FormField label="分类"><Input value={category} onChange={setCategory} /></FormField>
            <FormField label="标签（逗号分隔）"><Input value={tags} onChange={setTags} placeholder="CVE-2021-44228" /></FormField>
          </Modal.Body>
          <Modal.Footer>
            <Button variant="secondary" onPress={() => setOpen(false)}>取消创建</Button>
            <Button onPress={() => { onCreate({title, content, category, tags: tags.split(",").map((t) => t.trim()).filter(Boolean)}); setOpen(false); }}>
              保存条目
            </Button>
          </Modal.Footer>
        </Modal.Dialog></Modal.Container></Modal.Backdrop>
      </Modal>
    </>
  );
}

/* ── 技能包 ──────────────────────────────────────────────────── */
export function Skills({notify}) {
  const [items, setItems] = useState([]);
  const load = useCallback(async () => {
    try {
      setItems(await get("/api/skills"));
    } catch (e) {
      notify(e.message, "danger");
    }
  }, [notify]);
  useEffect(() => {
    load();
  }, [load]);

  const execute = async (id) => {
    try {
      const d = await post(`/api/skills/${id}/execute`, {});
      if (d?.approval_id) notify("技能执行已提交审批", "success");
      else notify("技能已执行", "success");
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <PageHeader title="技能包" subtitle="可复用的自动化攻击技能（执行受审批管控）" />
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {items.map((s) => (
          <Card key={s.id} className="flex flex-col gap-2 p-4">
            <div className="flex items-center justify-between">
              <p className="text-base font-semibold text-foreground">{s.name}</p>
              <Chip color={s.enabled ? "success" : "warning"} size="sm" variant="flat">{s.enabled ? "已启用" : "禁用"}</Chip>
            </div>
            <p className="text-sm text-muted-foreground">{s.description}</p>
            <p className="rounded-md bg-terminal-bg p-2 font-mono text-xs text-foreground">
              {(s.steps || []).join(" ")}
            </p>
            <div className="flex items-center gap-2">
              {(s.tools || []).map((t) => (
                <Chip key={t} color="neutral" size="sm" variant="flat">{t}</Chip>
              ))}
              <span className="flex-1" />
              <Button size="sm" onPress={() => execute(s.id)}>执行技能</Button>
            </div>
          </Card>
        ))}
      </div>
    </div>
  );
}

/* ── 任务管理 ──────────────────────────────────────────────────── */
export function Tasks({notify}) {
  const [items, setItems] = useState([]);
  const load = useCallback(async () => {
    try {
      setItems(await get("/api/tasks"));
    } catch (e) {
      notify(e.message, "danger");
    }
  }, [notify]);
  useEffect(() => {
    load();
  }, [load]);

  const update = async (id, status) => {
    try {
      await put(`/api/tasks/${id}`, {status});
      notify("任务状态已更新", "success");
      load();
    } catch (e) {
      notify(e.message, "danger");
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <PageHeader title="任务管理" subtitle="安全整改与运营任务" />
      <Card className="overflow-x-auto p-4">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-border text-left text-muted-foreground">
              <th className="p-2">任务</th>
              <th className="p-2">优先级</th>
              <th className="p-2">状态</th>
              <th className="p-2">截止</th>
              <th className="p-2">操作</th>
            </tr>
          </thead>
          <tbody>
            {items.map((t) => (
              <tr key={t.id} className="border-b border-border">
                <td className="p-2 text-foreground">{t.title}</td>
                <td className="p-2"><Chip color={t.priority === "high" ? "danger" : t.priority === "medium" ? "warning" : "success"} size="sm" variant="flat">{t.priority}</Chip></td>
                <td className="p-2"><Chip color="neutral" size="sm" variant="flat">{t.status}</Chip></td>
                <td className="p-2 text-muted-foreground">{t.due || "—"}</td>
                <td className="p-2">
                  {t.status !== "done" ? (
                    <Button size="sm" variant="secondary" onPress={() => update(t.id, "done")}>
                      标记完成
                    </Button>
                  ) : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}
