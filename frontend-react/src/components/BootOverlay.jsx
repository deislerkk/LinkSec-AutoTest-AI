// 莱茵风开机/登录层：深绿网格背景 + 粒子数据流 + 自检日志动画（canvas 自绘）。
import {useCallback, useEffect, useRef, useState} from "react";
import {Button, Card, Input, Label, TextField} from "@heroui/react";
import {IconKey, IconUser} from "./icons";
import {api, setToken} from "../api";

const BOOT_LINES = [
  "▸ 正在初始化 LinkSec 引擎 …",
  "▸ 校验平台完整性（SHA-256）…",
  "▸ 加载渗透测试工具链检测…",
  "▸ 建立安全会话通道…",
  "▸ 平台版本 v4.1.0 · 状态 online",
];

function useBootCanvas() {
  const ref = useRef(null);
  useEffect(() => {
    const cv = ref.current;
    if (!cv) return undefined;
    const ctx = cv.getContext("2d");
    let raf;
    let W;
    let H;
    const ps = [];
    const resize = () => {
      W = cv.width = Math.max(1, Math.floor(cv.offsetWidth * (window.devicePixelRatio || 1)));
      H = cv.height = Math.max(1, Math.floor(cv.offsetHeight * (window.devicePixelRatio || 1)));
    };
    resize();
    window.addEventListener("resize", resize);
    for (let i = 0; i < 70; i += 1) {
      ps.push({
        x: Math.random(),
        y: Math.random(),
        r: Math.random() * 1.6 + 0.4,
        s: Math.random() * 0.00035 + 0.0001,
        a: Math.random() * 0.45 + 0.12,
        drift: (Math.random() - 0.5) * 0.00012,
      });
    }
    const loop = () => {
      ctx.clearRect(0, 0, W, H);
      const dpr = window.devicePixelRatio || 1;
      // 网格
      ctx.strokeStyle = "rgba(46, 160, 106, 0.10)";
      ctx.lineWidth = 1;
      const step = 42 * dpr;
      for (let x = 0; x <= W; x += step) {
        ctx.beginPath();
        ctx.moveTo(x, 0);
        ctx.lineTo(x, H);
        ctx.stroke();
      }
      for (let y = 0; y <= H; y += step) {
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(W, y);
        ctx.stroke();
      }
      // 粒子
      ps.forEach((p) => {
        p.y -= p.s;
        p.x += p.drift;
        if (p.y < 0) {
          p.y = 1;
          p.x = Math.random();
        }
        ctx.fillStyle = `rgba(46, 180, 118, ${p.a})`;
        ctx.beginPath();
        ctx.arc(p.x * W, p.y * H, p.r * dpr, 0, Math.PI * 2);
        ctx.fill();
      });
      raf = requestAnimationFrame(loop);
    };
    raf = requestAnimationFrame(loop);
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener("resize", resize);
    };
  }, []);
  return ref;
}

export default function BootOverlay({onLogin}) {
  const canvasRef = useBootCanvas();
  const [stage, setStage] = useState("boot"); // boot | login
  const [lines, setLines] = useState([]);
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("admin123");
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);

  useEffect(() => {
    let i = 0;
    const timer = setInterval(() => {
      setLines(BOOT_LINES.slice(0, i + 1));
      i += 1;
      if (i >= BOOT_LINES.length) {
        clearInterval(timer);
        setTimeout(() => setStage("login"), 500);
      }
    }, 260);
    return () => clearInterval(timer);
  }, []);

  const submitLogin = useCallback(async () => {
    setPending(true);
    setError("");
    try {
      const d = await api("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({username, password}),
      });
      setToken(d.token);
      onLogin(d.user);
    } catch (e) {
      setError(e.message || "登录失败");
    } finally {
      setPending(false);
    }
  }, [username, password, onLogin]);

  return (
    <div className="relative flex h-full items-center justify-center overflow-hidden bg-black">
      <canvas ref={canvasRef} className="absolute inset-0 h-full w-full" />
      {stage === "boot" ? (
        <div className="z-10 flex w-full max-w-md flex-col gap-2 px-6 font-mono text-sm text-matrix">
          {lines.map((l) => (
            <div key={l} className="animate-pulse">
              {l}
            </div>
          ))}
        </div>
      ) : (
        <Card className="z-10 w-full max-w-sm">
          <Card.Header className="flex flex-col gap-1">
            <Card.Title className="text-xl">LinkSec·AutoTest AI</Card.Title>
            <Card.Description>自动化渗透测试平台 · v4.1.0</Card.Description>
          </Card.Header>
          <Card.Body className="flex flex-col gap-4">
            <TextField
              value={username}
              onChange={setUsername}
              label="登录账号"
              isRequired
              validationBehavior="aria"
            >
              <Label>登录账号</Label>
              <Input startContent={<IconUser className="size-4" />} placeholder="admin" />
            </TextField>
            <TextField
              value={password}
              onChange={setPassword}
              type="password"
              isRequired
              isInvalid={Boolean(error)}
              validationBehavior="aria"
            >
              <Label>登录密码</Label>
              <Input startContent={<IconKey className="size-4" />} placeholder="••••••••" />
            </TextField>
            {error ? <p className="text-sm text-danger">{error}</p> : null}
          </Card.Body>
          <Card.Footer className="justify-end">
            <Button isPending={pending} onPress={submitLogin}>
              登录平台
            </Button>
          </Card.Footer>
        </Card>
      )}
    </div>
  );
}
