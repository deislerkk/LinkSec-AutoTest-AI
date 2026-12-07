import { useState } from "react";
import { Alert, Button, Card, Input, Label, TextField, toast } from "@heroui/react";
import { Key } from "@gravity-ui/icons";
import { Link, Navigate, useNavigate } from "react-router-dom";

import { errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";

export function ChangePasswordPage() {
  const { user, loading, mustChangePassword, changePassword } = useAuth();
  const navigate = useNavigate();
  const [oldPassword, setOldPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background text-muted">
        <div className="flex flex-col items-center gap-3">
          <span
            aria-hidden="true"
            className="size-6 animate-spin rounded-full border-2 border-border border-t-accent"
          />
          <p className="text-sm">正在恢复会话…</p>
        </div>
      </div>
    );
  }

  if (!user) return <Navigate replace to="/login" />;

  const handleSubmit = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError(null);

    if (newPassword.length < 8) {
      setError("新密码至少需要 8 位字符");
      return;
    }
    if (newPassword !== confirmPassword) {
      setError("两次输入的新密码不一致");
      return;
    }

    setSubmitting(true);
    try {
      await changePassword(oldPassword, newPassword);
      toast.success("密码已修改，请使用新密码重新登录");
      navigate("/login", { replace: true });
    } catch (err) {
      setError(errorMessage(err));
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-background px-6 py-10">
      <Card className="w-full max-w-[440px] gap-0 rounded-2xl border border-separator p-0 shadow-overlay">
        <Card.Header className="px-6 pb-0 pt-6">
          <span className="mb-3 flex size-10 items-center justify-center rounded-xl bg-accent/10 text-accent">
            <Key className="size-5" />
          </span>
          <Card.Title className="text-base font-semibold">修改密码</Card.Title>
          <Card.Description className="mt-1 text-sm text-muted">
            {mustChangePassword
              ? "为安全起见，首次登录必须先修改默认密码（至少 8 位）。"
              : "修改成功后会话令牌会被吊销，需要重新登录。"}
          </Card.Description>
        </Card.Header>

        <Card.Content className="px-6 py-5">
          <form className="flex flex-col gap-3.5" onSubmit={handleSubmit}>
            <input
              autoComplete="username"
              className="hidden"
              name="username"
              readOnly
              type="text"
              value={user.username}
            />
            <TextField isRequired name="old_password" type="password" value={oldPassword} onChange={setOldPassword}>
              <Label>原密码</Label>
              <Input autoComplete="current-password" placeholder="请输入当前密码" />
            </TextField>

            <TextField isRequired name="new_password" type="password" value={newPassword} onChange={setNewPassword}>
              <Label>新密码</Label>
              <Input autoComplete="new-password" placeholder="至少 8 位字符" />
            </TextField>

            <TextField
              isRequired
              name="confirm_password"
              type="password"
              value={confirmPassword}
              onChange={setConfirmPassword}
            >
              <Label>确认新密码</Label>
              <Input autoComplete="new-password" placeholder="再次输入新密码" />
            </TextField>

            {error ? (
              <Alert status="danger">
                <Alert.Indicator />
                <Alert.Content>
                  <Alert.Description>{error}</Alert.Description>
                </Alert.Content>
              </Alert>
            ) : null}

            <Button isDisabled={submitting} type="submit" variant="primary">
              {submitting ? "正在修改…" : "确认修改"}
            </Button>

            {!mustChangePassword ? (
              <Link className="text-center text-sm text-accent no-underline hover:underline" to="/">
                返回控制台
              </Link>
            ) : null}
          </form>
        </Card.Content>
      </Card>
    </div>
  );
}
