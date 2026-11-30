// API 访问层：与 Go/Python 双后端契约一致；token 内存持有，401 时触发登录。
// 网络不可达（离线 demo）时自动回退内置演示数据层。
import {demoRespond} from "./demoData";

let token = localStorage.getItem("linksec-token") || "";

export function setToken(t) {
  token = t || "";
  if (t) localStorage.setItem("linksec-token", t);
  else localStorage.removeItem("linksec-token");
}

export function getToken() {
  return token;
}

export async function api(path, opts = {}) {
  const headers = {"Content-Type": "application/json", ...(opts.headers || {})};
  if (token) headers.Authorization = "Bearer " + token;
  try {
    const resp = await fetch(path, {...opts, headers});
    if (resp.status === 401 && !path.startsWith("/api/auth/login")) {
      setToken("");
      window.dispatchEvent(new CustomEvent("linksec:unauthorized"));
      throw new Error("未登录或会话已过期");
    }
    if (!resp.ok) {
      let msg = `HTTP ${resp.status}`;
      try {
        const body = await resp.json();
        if (body?.error) msg = body.error;
      } catch {
        /* 忽略非 JSON 错误体 */
      }
      const err = new Error(msg);
      err.status = resp.status;
      throw err;
    }
    return resp.json();
  } catch (e) {
    // 离线演示回退：仅当网络层失败（TypeError）时使用内置数据
    if (e instanceof TypeError) {
      const d = demoRespond(path, opts.method || "GET", opts.body ? JSON.parse(opts.body) : {});
      if (d.status < 400) return d.body;
    }
    throw e;
  }
}

export const get = (p) => api(p);
export const post = (p, body) => api(p, {method: "POST", body: JSON.stringify(body || {})});
export const put = (p, body) => api(p, {method: "PUT", body: JSON.stringify(body || {})});
export const del = (p) => api(p, {method: "DELETE"});
