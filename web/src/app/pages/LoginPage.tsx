import { useEffect, useState } from "react";
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Input,
  Label,
  TextField,
} from "@heroui/react";
import {
  ArrowRotateLeft,
  CircleCheck,
  CirclePlay,
  CircleXmark,
  ShieldCheck,
} from "@gravity-ui/icons";
import { Navigate, useNavigate } from "react-router-dom";

import { apiSilent, errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type { HealthInfo } from "@/lib/types";

const CAPABILITIES = [
  { icon: CirclePlay, text: "真实 Kali 工具链扫描与实时日志" },
  { icon: ShieldCheck, text: "证据链、资产与漏洞关联" },
  { icon: CircleCheck, text: "AI 分析、攻击链与报告交付" },
  { icon: CircleCheck, text: "RBAC、审批与审计留痕" },
];

export function LoginPage() {
  const { user, login } = useAuth();
  const navigate = useNavigate();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [acknowledged, setAcknowledged] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [health, setHealth] = useState<HealthInfo | null>(null);
  const [healthLoading, setHealthLoading] = useState(true);

  const checkHealth = async () => {
    setHealthLoading(true);
    const info = await apiSilent<HealthInfo>("/health");
    setHealth(info);
    setHealthLoading(false);
  };

  useEffect(() => {
    void checkHealth();
  }, []);

  if (user) {
    return <Navigate replace to={user.must_change_password ? "/change-password" : "/"} />;
  }


  const handleSubmit = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (submitting) return;
    setError(null);
    setSubmitting(true);
    try {
      const result = await login(username.trim(), password);
      navigate(result.mustChangePassword ? "/change-password" : "/", { replace: true });
    } catch (err) {
      setError(errorMessage(err));
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen flex-col bg-background">
      <div className="mx-auto flex w-full max-w-[1040px] flex-1 items-center px-6 py-10">
        <div className="grid w-full items-center gap-10 md:grid-cols-[1fr_400px]">
          <section className="hidden flex-col gap-6 md:flex">
            <div className="flex items-center gap-3">
              <span className="flex size-11 items-center justify-center rounded-xl bg-accent text-accent-foreground">
                <ShieldCheck className="size-6" />
              </span>
              <div>
                <p className="text-xl font-semibold tracking-tight text-foreground">LinkSec·AutoTest AI</p>
                <p className="text-sm text-muted">自托管自动化渗透测试平台</p>
              </div>
            </div>

            <p className="max-w-md text-sm leading-relaxed text-muted">
              把真实工具执行、AI 辅助分析、资产与漏洞台账、审批与审计收进同一个工作台。
              所有动作都留在可复现、可追溯的证据链里。
            </p>

            <ul className="flex flex-col gap-2.5">
              {CAPABILITIES.map((item) => {
                const Icon = item.icon;
                return (
                  <li className="flex items-center gap-2.5 text-sm text-foreground" key={item.text}>
                    <Icon className="size-4 shrink-0 text-accent" />
                    {item.text}
                  </li>
                );
              })}
            </ul>

            <p className="text-xs text-muted">
              版本 v{health?.version ?? "4.3.0"} · 仅限已获授权的安全测试 · 全中文界面
            </p>
          </section>

          <Card className="gap-0 rounded-2xl border border-separator p-0 shadow-overlay">
            <Card.Header className="px-6 pb-0 pt-6">
              <Card.Title className="text-base font-semibold">登录控制台</Card.Title>
              <Card.Description className="mt-1 text-sm text-muted">
                确认授权范围后，使用平台账号进入。
              </Card.Description>
            </Card.Header>

            <Card.Content className="flex flex-col gap-4 px-6 py-5">
              <Alert status="warning">
                <Alert.Indicator />
                <Alert.Content>
                  <Alert.Title>授权声明确认</Alert.Title>
                  <Alert.Description>
                    本平台仅用于已获得书面授权的渗透测试与安全评估，所有扫描与高危动作都会写入审计日志。
                  </Alert.Description>
                </Alert.Content>
              </Alert>

              <div className="rounded-lg border border-separator bg-default/40 px-3 py-2.5">
                <Checkbox isSelected={acknowledged} onChange={setAcknowledged}>
                  <Checkbox.Content>
                    <Checkbox.Control>
                      <Checkbox.Indicator />
                    </Checkbox.Control>
                    我确认已在授权范围内使用本平台
                  </Checkbox.Content>
                </Checkbox>
              </div>

              <div className="flex items-center justify-between gap-3 rounded-lg border border-separator bg-default/60 px-3 py-2 text-xs">
                <span className="flex min-w-0 items-center gap-2">
                  {healthLoading ? (
                    <span
                      aria-hidden="true"
                      className="size-3 animate-spin rounded-full border-2 border-border border-t-accent"
                    />
                  ) : health ? (
                    <CircleCheck className="size-4 shrink-0 text-success" />
                  ) : (
                    <CircleXmark className="size-4 shrink-0 text-danger" />
                  )}
                  <span className="truncate text-muted">
                    {healthLoading
                      ? "正在自检平台环境…"
                      : health
                        ? `平台在线 · v${health.version ?? "4.3.0"}`
                        : "后端离线，仍可尝试登录（登录后将重试）"}
                  </span>
                </span>
                <Button isIconOnly aria-label="重新自检" size="sm" variant="tertiary" onPress={() => void checkHealth()}>
                  <ArrowRotateLeft className="size-3.5" />
                </Button>
              </div>

              <form className="flex flex-col gap-3.5" onSubmit={handleSubmit}>
                <TextField isRequired name="username" value={username} onChange={setUsername}>
                  <Label>账号</Label>
                  <Input autoComplete="username" placeholder="请输入平台账号" />
                </TextField>

                <TextField isRequired name="password" type="password" value={password} onChange={setPassword}>
                  <Label>密码</Label>
                  <Input autoComplete="current-password" placeholder="请输入登录密码" />
                </TextField>

                {error ? (
                  <Alert status="danger">
                    <Alert.Indicator />
                    <Alert.Content>
                      <Alert.Description>{error}</Alert.Description>
                    </Alert.Content>
                  </Alert>
                ) : null}

                <Button
                  className="mt-1 w-full"
                  isDisabled={!acknowledged || submitting}
                  type="submit"
                  variant={acknowledged ? "primary" : "secondary"}
                >
                  {submitting ? "正在验证…" : "登录控制台"}
                </Button>
              </form>

              <p className="text-center text-xs text-muted">
                首次登录需修改默认密码 · 高危动作受审批与审计约束
              </p>
            </Card.Content>
          </Card>
        </div>
      </div>
    </div>
  );
}
