/**
 * 统一 API 客户端。
 * - 同源 /api（Vite dev server 代理到 Go 后端 127.0.0.1:15001）
 * - Authorization: Bearer <token>
 * - 401 自动清理会话并广播 linksec:unauthorized
 * - EventSource 无法携带 Header，SSE 通过 ?token= 传递令牌
 */

export const API_BASE = (import.meta.env.VITE_API_BASE as string | undefined) ?? "/api";
export const TOKEN_KEY = "linksec_token";
export const UNAUTHORIZED_EVENT = "linksec:unauthorized";

export class ApiError extends Error {
  status: number;
  payload: unknown;

  constructor(status: number, message: string, payload: unknown = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.payload = payload;
  }
}

export function getToken(): string {
  try {
    return localStorage.getItem(TOKEN_KEY) ?? "";
  } catch {
    return "";
  }
}

export function setToken(token: string | null) {
  try {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
  } catch {
    /* localStorage 不可用时忽略 */
  }
}

type QueryValue = string | number | boolean | null | undefined;

export interface ApiOptions {
  method?: "GET" | "POST" | "PUT" | "DELETE" | "PATCH";
  body?: unknown;
  query?: Record<string, QueryValue>;
  signal?: AbortSignal;
}

function buildPath(path: string, query?: Record<string, QueryValue>): string {
  if (!query) return path;
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null || value === "") continue;
    params.set(key, String(value));
  }
  const qs = params.toString();
  return qs ? `${path}?${qs}` : path;
}

export async function api<T = unknown>(path: string, options: ApiOptions = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  const token = getToken();

  if (token) headers["Authorization"] = `Bearer ${token}`;

  const method = options.method ?? (options.body !== undefined ? "POST" : "GET");
  if (options.body !== undefined) headers["Content-Type"] = "application/json";

  const response = await fetch(`${API_BASE}${buildPath(path, options.query)}`, {
    method,
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    signal: options.signal,
  });

  if (response.status === 401) {
    setToken(null);
    window.dispatchEvent(new CustomEvent(UNAUTHORIZED_EVENT));
  }

  const text = await response.text();
  let payload: unknown = null;
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = text;
    }
  }

  if (!response.ok) {
    const message =
      payload && typeof payload === "object" && "error" in payload
        ? String((payload as { error: unknown }).error)
        : response.status === 202
          ? "已提交审批，等待管理员处理"
          : `请求失败（HTTP ${response.status}）`;
    throw new ApiError(response.status, message, payload);
  }

  // 审批模式：高危动作返回 202 + {approval_id,status:"pending"}。
  // 统一抛 ApiError(202)，页面按“已提交审批”处理，避免误报成功。
  if (response.status === 202) {
    throw new ApiError(202, "已提交审批，等待管理员处理", payload);
  }

  return payload as T;
}

/** 静默请求：用于导航徽标等非关键数据，失败返回 null。 */
export async function apiSilent<T = unknown>(path: string, options: ApiOptions = {}): Promise<T | null> {
  try {
    return await api<T>(path, options);
  } catch {
    return null;
  }
}

export interface ScanStreamEvent {
  ts?: string;
  level?: string;
  message?: string;
  type?: string;
  line?: string;
  status?: string;
  error?: string;
  [key: string]: unknown;
}

export interface ScanStreamHandlers {
  /** 未命名 message：扫描日志行。 */
  onLog?: (event: ScanStreamEvent) => void;
  /** 命名事件 done：扫描结束，连接随即关闭。 */
  onDone?: (event: ScanStreamEvent | null) => void;
  /** 命名事件 error：服务端报告的错误。 */
  onError?: (event: ScanStreamEvent | null) => void;
  /** 网络层错误（EventSource 会自动重连，按需处理）。 */
  onNetworkError?: () => void;
}

/**
 * 扫描实时日志 SSE。
 * EventSource 无法携带 Header，服务端支持 ?token=；日志是未命名 message，
 * 结束/错误是命名事件，收到 done 后必须关闭，否则 EventSource 会无限重放。
 */
export function openScanStream(scanId: string, handlers: ScanStreamHandlers): () => void {
  const token = getToken();
  const url = `${API_BASE}/scans/${encodeURIComponent(scanId)}/stream?token=${encodeURIComponent(token)}`;
  const source = new EventSource(url);

  const parse = (data: string): ScanStreamEvent | null => {
    try {
      return JSON.parse(data) as ScanStreamEvent;
    } catch {
      return null;
    }
  };

  source.onmessage = (event) => {
    const payload = parse(event.data);
    if (payload) handlers.onLog?.(payload);
    else handlers.onLog?.({ type: "raw", line: event.data });
  };

  source.addEventListener("done", (event) => {
    handlers.onDone?.(parse((event as MessageEvent).data));
    source.close();
  });

  source.addEventListener("error", (event) => {
    const message = event as MessageEvent;
    if (message.data) {
      handlers.onError?.(parse(message.data));
      source.close();
    } else {
      handlers.onNetworkError?.();
    }
  });

  return () => source.close();
}

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  if (error instanceof Error) return error.message;
  return "未知错误";
}
