import { useMemo, useState } from "react";
import {
  Button,
  Checkbox,
  CheckboxGroup,
  Input,
  Label,
  ListBox,
  Select,
  TextField,
  toast,
} from "@heroui/react";
import { Key, Pencil, Persons, Plus, TrashBin } from "@gravity-ui/icons";

import {
  ConfirmDialog,
  DataTable,
  ErrorState,
  IdentityCell,
  ModalShell,
  OverflowMenu,
  PageContainer,
  PageHeader,
  Panel,
  TagChip,
} from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { fmtDateTime } from "@/lib/format";
import { useAsyncData } from "@/lib/hooks";
import { ROLE_LABEL } from "@/lib/labels";

interface UserRow {
  id: string;
  username: string;
  name?: string;
  role: string;
  status?: string;
  last_login?: string;
  must_change_password?: boolean;
  created_at?: string;
}

interface RoleRow {
  id: string;
  name: string;
  perms?: string[];
  builtin?: boolean;
}

interface PermItem {
  id: string;
  name: string;
}

interface UsersBundle {
  users: UserRow[];
  roles: RoleRow[];
  catalog: PermItem[];
}

const ROLE_ORDER = ["admin", "operator", "viewer"];

/** 权限目录的展示顺序（与规格 §5.3 一致；未知权限追加到末尾）。 */
const PERM_ORDER = [
  "scan:write",
  "vuln:write",
  "asset:write",
  "chain:write",
  "project:write",
  "report:write",
  "c2:write",
  "webshell:write",
  "terminal:write",
  "knowledge:write",
  "skill:write",
  "task:write",
  "bot:write",
  "approval:write",
  "users:write",
  "roles:write",
  "agent:write",
  "settings:write",
];

function sortCatalog(items: PermItem[]): PermItem[] {
  const weight = new Map(PERM_ORDER.map((id, index) => [id, index]));
  return [...items].sort(
    (a, b) => (weight.get(a.id) ?? PERM_ORDER.length) - (weight.get(b.id) ?? PERM_ORDER.length),
  );
}

function sortUsers(users: UserRow[]): UserRow[] {
  return [...users].sort((a, b) => {
    if (a.username === "admin") return -1;
    if (b.username === "admin") return 1;
    return a.username.localeCompare(b.username);
  });
}

function sortRoles(roles: RoleRow[]): RoleRow[] {
  return [...roles].sort((a, b) => {
    const ai = ROLE_ORDER.indexOf(a.id);
    const bi = ROLE_ORDER.indexOf(b.id);
    if (ai !== -1 || bi !== -1) {
      if (ai === -1) return 1;
      if (bi === -1) return -1;
      return ai - bi;
    }
    return a.id.localeCompare(b.id);
  });
}

type RoleModalState = { mode: "create" } | { mode: "edit"; role: RoleRow } | null;

type DeleteTarget = { type: "user"; user: UserRow } | { type: "role"; role: RoleRow } | null;

export function UsersPage() {
  const { user } = useAuth();
  const canWrite = user?.role === "admin";

  const { data, loading, error, reload } = useAsyncData<UsersBundle>(async () => {
    const [users, roles, catalog] = await Promise.all([
      api<UserRow[]>("/users"),
      api<RoleRow[]>("/roles"),
      api<{ items?: PermItem[] }>("/roles/catalog"),
    ]);
    return {
      users: sortUsers(users),
      roles: sortRoles(roles),
      catalog: sortCatalog(catalog.items ?? []),
    };
  }, []);

  const [userModalOpen, setUserModalOpen] = useState(false);
  const [roleModal, setRoleModal] = useState<RoleModalState>(null);
  const [deleteTarget, setDeleteTarget] = useState<DeleteTarget>(null);
  const [submitting, setSubmitting] = useState(false);
  const [deleting, setDeleting] = useState(false);

  // 新建用户表单
  const [newUsername, setNewUsername] = useState("");
  const [newName, setNewName] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRole, setNewRole] = useState("viewer");

  // 角色表单
  const [roleId, setRoleId] = useState("");
  const [roleName, setRoleName] = useState("");
  const [rolePerms, setRolePerms] = useState<string[]>([]);

  const users = data?.users ?? [];
  const roles = data?.roles ?? [];
  const catalog = data?.catalog ?? [];

  const permName = useMemo(() => {
    const map = new Map(catalog.map((item) => [item.id, item.name]));
    return (perm: string) => map.get(perm) ?? perm;
  }, [catalog]);

  const roleLabel = (roleIdValue: string): string => {
    const found = roles.find((item) => item.id === roleIdValue);
    return found?.name ?? ROLE_LABEL[roleIdValue] ?? roleIdValue;
  };

  const roleTone = (roleIdValue: string): "accent" | "default" | "warning" => {
    if (roleIdValue === "admin") return "accent";
    if (roleIdValue === "operator") return "default";
    return "default";
  };

  const userCountOf = (roleIdValue: string) => users.filter((item) => item.role === roleIdValue).length;

  const openCreateUser = () => {
    setNewUsername("");
    setNewName("");
    setNewPassword("");
    setNewRole(roles.some((item) => item.id === "viewer") ? "viewer" : (roles[0]?.id ?? "viewer"));
    setUserModalOpen(true);
  };

  const openCreateRole = () => {
    setRoleId("");
    setRoleName("");
    setRolePerms([]);
    setRoleModal({ mode: "create" });
  };

  const openEditRole = (role: RoleRow) => {
    setRoleId(role.id);
    setRoleName(role.name);
    setRolePerms((role.perms ?? []).filter((perm) => perm !== "*"));
    setRoleModal({ mode: "edit", role });
  };

  const submitUser = async () => {
    if (!newUsername.trim()) {
      toast.warning("请输入用户名");
      return;
    }
    if (newPassword.length < 8) {
      toast.warning("初始密码至少 8 位");
      return;
    }
    setSubmitting(true);
    try {
      await api("/users", {
        method: "POST",
        body: {
          username: newUsername.trim(),
          password: newPassword,
          role: newRole,
          name: newName.trim(),
        },
      });
      toast.success("用户已创建", { description: "首次登录时会被要求修改初始密码。" });
      setUserModalOpen(false);
      await reload(true);
    } catch (err) {
      toast.danger("创建用户失败", { description: errorMessage(err) });
    } finally {
      setSubmitting(false);
    }
  };

  const submitRole = async () => {
    if (!roleModal) return;
    if (roleModal.mode === "create" && !/^[a-z0-9_-]{2,32}$/.test(roleId.trim())) {
      toast.warning("角色 ID 需为 2-32 位小写字母 / 数字 / 下划线 / 连字符");
      return;
    }
    if (!roleName.trim()) {
      toast.warning("请输入角色名称");
      return;
    }
    setSubmitting(true);
    try {
      if (roleModal.mode === "create") {
        await api("/roles", {
          method: "POST",
          body: { id: roleId.trim(), name: roleName.trim(), perms: rolePerms },
        });
        toast.success("角色已创建");
      } else {
        await api(`/roles/${encodeURIComponent(roleModal.role.id)}`, {
          method: "PUT",
          body: { name: roleName.trim(), perms: rolePerms },
        });
        toast.success("角色已保存");
      }
      setRoleModal(null);
      await reload(true);
    } catch (err) {
      toast.danger("保存角色失败", { description: errorMessage(err) });
    } finally {
      setSubmitting(false);
    }
  };

  const submitDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      if (deleteTarget.type === "user") {
        await api(`/users/${encodeURIComponent(deleteTarget.user.username)}`, { method: "DELETE" });
        toast.success("用户已删除", { description: deleteTarget.user.username });
      } else {
        await api(`/roles/${encodeURIComponent(deleteTarget.role.id)}`, { method: "DELETE" });
        toast.success("角色已删除", { description: deleteTarget.role.id });
      }
      setDeleteTarget(null);
      await reload(true);
    } catch (err) {
      toast.danger("删除失败", { description: errorMessage(err) });
    } finally {
      setDeleting(false);
    }
  };

  const userColumns = [
    {
      id: "username",
      header: "用户名",
      isRowHeader: true,
      cell: (row: UserRow) => (
        <span className="flex items-center gap-2">
          <IdentityCell description={row.name || "—"} name={row.username} />
          {row.username === "admin" ? <TagChip tone="accent">内置</TagChip> : null}
        </span>
      ),
    },
    {
      id: "role",
      header: "角色",
      cell: (row: UserRow) => (
        <TagChip tone={roleTone(row.role)}>{roleLabel(row.role)}</TagChip>
      ),
    },
    {
      id: "status",
      header: "状态",
      cell: (row: UserRow) => (
        <span className="flex flex-wrap items-center gap-1">
          <TagChip tone={row.status === "active" ? "success" : "warning"}>
            {row.status === "active" ? "活跃" : "禁用"}
          </TagChip>
          {row.must_change_password ? <TagChip tone="warning">待首次改密</TagChip> : null}
        </span>
      ),
    },
    {
      id: "last_login",
      header: "最近登录",
      cell: (row: UserRow) => (
        <span className="tabular whitespace-nowrap text-xs text-muted">{fmtDateTime(row.last_login)}</span>
      ),
    },
    {
      id: "actions",
      header: "操作",
      cell: (row: UserRow) =>
        canWrite && row.username !== "admin" ? (
          <OverflowMenu
            actions={[{ id: "delete", label: "删除用户", danger: true }]}
            onAction={() => setDeleteTarget({ type: "user", user: row })}
          />
        ) : (
          <span className="text-xs text-muted">—</span>
        ),
    },
  ];

  return (
    <PageContainer>
      <PageHeader
        actions={
          canWrite ? (
            <Button variant="primary" onPress={openCreateUser}>
              <Plus className="size-4" />
              新建用户
            </Button>
          ) : (
            <TagChip tone="default">只读（仅管理员可管理用户与角色）</TagChip>
          )
        }
        description="平台 RBAC — 多用户 · 角色权限 · 登录保护"
        title="用户与角色"
      />

      {error ? (
        <Panel padded={false} title="加载失败">
          <ErrorState message={error} onRetry={() => void reload()} />
        </Panel>
      ) : (
        <div className="grid gap-4 xl:grid-cols-[1.35fr_1fr]">
          <Panel description={`共 ${users.length} 个用户；新用户首次登录需修改初始密码。`} padded={false} title="用户列表">
            <DataTable
              ariaLabel="用户列表"
              columns={userColumns}
              empty={{
                title: "暂无用户",
                hint: "点击右上角「新建用户」创建第一个业务账号。",
                action: canWrite ? (
                  <Button size="sm" variant="secondary" onPress={openCreateUser}>
                    新建用户
                  </Button>
                ) : undefined,
              }}
              getRowId={(row) => row.username}
              isLoading={loading}
              rows={users}
            />
          </Panel>

          <Panel
            actions={
              canWrite ? (
                <Button size="sm" variant="secondary" onPress={openCreateRole}>
                  <Plus className="size-4" />
                  新建角色
                </Button>
              ) : null
            }
            description="权限来自固定目录；全部不勾选为只读角色。"
            padded={false}
            title="角色权限"
          >
            {loading ? (
              <p className="px-4 py-6 text-sm text-muted">加载中…</p>
            ) : (
              <div className="divide-y divide-separator">
                {roles.map((role) => {
                  const perms = role.perms ?? [];
                  const all = perms.includes("*");
                  return (
                    <div className="px-4 py-3" key={role.id}>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-medium text-foreground">{role.name}</span>
                        {role.builtin ? <TagChip tone="default">内置</TagChip> : null}
                        <span className="mono-value text-xs text-muted">{role.id}</span>
                        <span className="ml-auto text-xs text-muted">{userCountOf(role.id)} 个用户</span>
                        {canWrite && !role.builtin ? (
                          <span className="flex items-center gap-1">
                            <Button isIconOnly aria-label="编辑角色" size="sm" variant="tertiary" onPress={() => openEditRole(role)}>
                              <Pencil className="size-4" />
                            </Button>
                            <Button
                              isIconOnly
                              aria-label="删除角色"
                              size="sm"
                              variant="tertiary"
                              onPress={() => setDeleteTarget({ type: "role", role })}
                            >
                              <TrashBin className="size-4 text-danger" />
                            </Button>
                          </span>
                        ) : null}
                      </div>
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        {all ? (
                          <TagChip tone="accent">全部权限 *</TagChip>
                        ) : perms.length ? (
                          perms.map((perm) => <TagChip key={perm}>{permName(perm)}</TagChip>)
                        ) : (
                          <span className="text-xs text-muted">只读（无写权限）</span>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </Panel>
        </div>
      )}

      <p className="text-center text-xs text-muted">
        用户角色与权限变更会写入审计日志；内置角色不可编辑或删除，仍有用户使用的自定义角色需先迁移用户。
      </p>

      {/* 新建用户 */}
      <ModalShell
        footer={
          <>
            <Button isDisabled={submitting} variant="tertiary" onPress={() => setUserModalOpen(false)}>
              取消
            </Button>
            <Button isDisabled={submitting} variant="primary" onPress={() => void submitUser()}>
              {submitting ? "创建中…" : "创建"}
            </Button>
          </>
        }
        isOpen={userModalOpen}
        onOpenChange={setUserModalOpen}
        title="新建用户"
      >
        <div className="flex flex-col gap-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <TextField isRequired value={newUsername} onChange={setNewUsername}>
              <Label>用户名</Label>
              <Input placeholder="如 zhang.san" />
            </TextField>
            <TextField value={newName} onChange={setNewName}>
              <Label>姓名</Label>
              <Input placeholder="张三" />
            </TextField>
          </div>
          <TextField isRequired type="password" value={newPassword} onChange={setNewPassword}>
            <Label>初始密码（至少 8 位）</Label>
            <Input placeholder="首次登录时需修改" />
          </TextField>
          <Select
            aria-label="角色"
            selectedKey={newRole}
            onSelectionChange={(key) => setNewRole(String(key))}
          >
            <Label>角色</Label>
            <Select.Trigger>
              <Select.Value />
              <Select.Indicator />
            </Select.Trigger>
            <Select.Popover>
              <ListBox>
                {roles.map((role) => (
                  <ListBox.Item id={role.id} key={role.id} textValue={`${role.name}（${role.id}）`}>
                    {role.name}（{role.id}）
                    <ListBox.ItemIndicator />
                  </ListBox.Item>
                ))}
              </ListBox>
            </Select.Popover>
          </Select>
          <p className="text-xs text-muted">
            <Key className="mr-1 inline size-3.5" />
            新用户创建后首次登录会被强制修改密码；角色不存在的请求会被后端回退为观察员。
          </p>
        </div>
      </ModalShell>

      {/* 新建 / 编辑角色 */}
      <ModalShell
        footer={
          <>
            <Button isDisabled={submitting} variant="tertiary" onPress={() => setRoleModal(null)}>
              取消
            </Button>
            <Button isDisabled={submitting} variant="primary" onPress={() => void submitRole()}>
              {submitting ? "保存中…" : "保存"}
            </Button>
          </>
        }
        isOpen={roleModal !== null}
        size="lg"
        onOpenChange={(open) => {
          if (!open) setRoleModal(null);
        }}
        title={roleModal?.mode === "edit" ? `编辑角色 ${roleModal.role.name}` : "新建角色"}
        description="角色 ID 创建后不可修改；权限变化会在用户下次请求时生效。"
      >
        <div className="flex flex-col gap-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <TextField isDisabled={roleModal?.mode === "edit"} value={roleId} onChange={setRoleId}>
              <Label>角色 ID（小写字母/数字/下划线/连字符，创建后不可改）</Label>
              <Input placeholder="如 pentester" />
            </TextField>
            <TextField value={roleName} onChange={setRoleName}>
              <Label>角色名称</Label>
              <Input placeholder="如 渗透工程师" />
            </TextField>
          </div>
          <div>
            <p className="mb-1.5 text-sm font-medium text-foreground">权限组合（全部不勾选 = 只读角色）</p>
            <CheckboxGroup
              className="grid max-h-64 grid-cols-1 gap-x-4 overflow-y-auto rounded-lg border border-separator p-3 sm:grid-cols-2"
              value={rolePerms}
              onChange={setRolePerms}
            >
              {catalog.map((perm) => (
                <Checkbox key={perm.id} value={perm.id}>
                  <Checkbox.Content>
                    <Checkbox.Control>
                      <Checkbox.Indicator />
                    </Checkbox.Control>
                    <span className="text-sm">{perm.name}</span>
                  </Checkbox.Content>
                </Checkbox>
              ))}
            </CheckboxGroup>
            <p className="mt-2 text-xs text-muted">
              注意：用户/角色/设置/智能体等写权限当前由后端强制仅 admin 生效，勾选对应权限对自定义角色暂无实际授权效果。
            </p>
          </div>
        </div>
      </ModalShell>

      {/* 删除确认 */}
      <ConfirmDialog
        confirmLabel="删除"
        description={
          deleteTarget?.type === "user"
            ? `确认删除用户 ${deleteTarget.user.username}？该用户将立即无法登录，操作不可撤销。`
            : deleteTarget?.type === "role"
              ? `确认删除角色 ${deleteTarget.role.id}？仍有用户使用该角色时后端会拒绝删除，请先迁移用户。`
              : ""
        }
        isOpen={deleteTarget !== null}
        isPending={deleting}
        title={deleteTarget?.type === "user" ? "删除用户" : "删除角色"}
        tone="danger"
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        onConfirm={() => void submitDelete()}
      />

      <span className="hidden">
        <Persons />
      </span>
    </PageContainer>
  );
}
