package gov

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

// ApprovalRequest 是「需要人工审批」时交给审批中心的原始输入。
type ApprovalRequest struct {
	Action Action
	Actor  Actor
	Method string
	Path   string
	Query  string
	Params map[string]string
	Body   map[string]any
}

// maxBodyBytes 是受治理请求体的上限：审批单要留存原始输入，不能无限读。
const maxBodyBytes = 1 << 20

// Router 是一个 mux 的治理路由表。
//
// 受治理路由只登记在 Router.routes 里，由 Gate 匹配并直达 handler；
// 未受治理路由交给内嵌的 ServeMux。这样路由与治理规则同源，
// 「新增高危 handler 忘了套门控」不再可能。
type Router struct {
	gov        *Governor
	mux        *http.ServeMux
	routes     []route
	registered []RouteInfo
}

// RouteInfo 是路由表的只读视图：契约夹具与审计需要知道「服务到底承诺了
// 哪些 method + path」，而 ServeMux 不提供枚举接口。它是纯数据，不含 handler。
type RouteInfo struct {
	Method   string `json:"method"`
	Path     string `json:"path"`
	Governed bool   `json:"governed"`
	Action   string `json:"action,omitempty"`
}

type route struct {
	method  string
	re      *regexp.Regexp
	params  []string
	action  Action
	handler http.HandlerFunc
}

// Router 创建一个与本次 Handler() 同寿命的路由表。
func (g *Governor) Router() *Router {
	return &Router{gov: g, mux: http.NewServeMux()}
}

// HandleFunc 注册未受治理路由（走 AuthAuthorize + ServeMux）。
func (r *Router) HandleFunc(pattern string, h http.HandlerFunc) {
	r.registered = append(r.registered, routeInfo(pattern, false, ""))
	r.mux.HandleFunc(pattern, h)
}

// Handle 注册未受治理的 http.Handler（静态资源等）。
func (r *Router) Handle(pattern string, h http.Handler) {
	r.registered = append(r.registered, routeInfo(pattern, false, ""))
	r.mux.Handle(pattern, h)
}

// Route 注册受治理路由：pattern 形如 "POST /api/terminal/exec"，
// actionID 必须在 Catalog 里。未知动作在启动时 panic。
func (r *Router) Route(pattern, actionID string, h http.HandlerFunc) {
	method, path, ok := strings.Cut(pattern, " ")
	if !ok || method == "" || path == "" {
		panic("gov: 路由模式必须形如 \"METHOD /path\"：" + pattern)
	}
	action, ok := r.gov.actions[actionID]
	if !ok {
		panic("gov: 路由绑定了未定义的动作：" + actionID)
	}
	method = strings.ToUpper(method)
	re := compilePath(path)
	for _, old := range r.routes {
		if old.method == method && old.re.String() == re.String() {
			panic("gov: 路由重复注册：" + pattern)
		}
	}
	r.routes = append(r.routes, route{
		method: method, re: re, params: paramNames(path),
		action: action, handler: h,
	})
	r.registered = append(r.registered, routeInfo(pattern, true, actionID))
}

// Routes 返回路由表快照（按 method + path 排序，输出稳定）。
// 受治理路由带 Action ID；未受治理路由 Action 为空。
func (r *Router) Routes() []RouteInfo {
	out := append([]RouteInfo(nil), r.registered...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		return out[i].Path < out[j].Path
	})
	return out
}

// routeInfo 把 "METHOD /path" 或 "/path" 模式解析成契约视图。
// 静态资源只登记 path，没有 method 语义，method 留空。
func routeInfo(pattern string, governed bool, action string) RouteInfo {
	method, path := "", pattern
	if i := strings.IndexByte(pattern, ' '); i > 0 {
		method, path = pattern[:i], strings.TrimSpace(pattern[i+1:])
	}
	return RouteInfo{Method: method, Path: path, Governed: governed, Action: action}
}

// ServeHTTP 只服务未受治理路由（受治理路由在 Gate 中结束）。
func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mux.ServeHTTP(w, req)
}

// Gate 是唯一的治理中间件：命中受治理路由 → 裁决 → 拒绝 / 转审批单 / 直达 handler；
// 未命中 → 交给 next（鉴权门 + ServeMux）。
func (r *Router) Gate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		rt, params, ok := r.match(req.Method, req.URL.Path)
		if !ok {
			next.ServeHTTP(w, req)
			return
		}
		actor, ok := r.gov.cfg.Actor(req)
		if !ok {
			writeError(w, http.StatusUnauthorized, "未登录")
			return
		}
		body, err := readBody(w, req)
		if err != nil {
			writeError(w, http.StatusRequestEntityTooLarge, "请求体过大或不可读")
			return
		}
		decision := Decide(r.gov.cfg.Policy(), actor, rt.action, body)
		switch decision.Outcome {
		case Deny:
			writeError(w, http.StatusForbidden, decision.Reason)
		case Pending:
			id, err := r.gov.cfg.Open(ApprovalRequest{
				Action: rt.action, Actor: actor,
				Method: req.Method, Path: req.URL.Path, Query: req.URL.RawQuery,
				Params: params, Body: body,
			})
			if err != nil {
				writeError(w, http.StatusInternalServerError, "创建审批单失败")
				return
			}
			if r.gov.cfg.Audit != nil {
				r.gov.cfg.Audit("approval_create", "审批单 "+id+"："+rt.action.Display+"（"+actor.Username+"）")
			}
			writeJSON(w, http.StatusAccepted, map[string]any{"approval_id": id, "status": "pending"})
		default:
			for name, value := range params {
				req.SetPathValue(name, value)
			}
			// 把裁决时的输入（参数、请求体、身份）交给 handler：
			// handler 用同一份输入调用 Governor.Execute，不再重新解析请求。
			in := Input{Params: params, Body: body, Actor: actor}
			req = req.WithContext(context.WithValue(req.Context(), inputKey{}, in))
			rt.handler(w, req)
		}
	})
}

// inputKey 是 Gate 放入请求上下文的治理输入键。
type inputKey struct{}

// InputFrom 取出 Gate 裁决时使用的输入（参数 / 请求体 / 身份）。
func InputFrom(r *http.Request) (Input, bool) {
	in, ok := r.Context().Value(inputKey{}).(Input)
	return in, ok
}

func (r *Router) match(method, path string) (route, map[string]string, bool) {
	for _, rt := range r.routes {
		if rt.method != method {
			continue
		}
		m := rt.re.FindStringSubmatch(path)
		if m == nil {
			continue
		}
		params := make(map[string]string, len(rt.params))
		for i, name := range rt.params {
			params[name] = m[i+1]
		}
		return rt, params, true
	}
	return route{}, nil, false
}

// readBody 读取并还原请求体：裁决需要输入，放行后 handler 仍需读取。
func readBody(w http.ResponseWriter, req *http.Request) (map[string]any, error) {
	if req.Body == nil {
		return map[string]any{}, nil
	}
	defer req.Body.Close()
	raw, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxBodyBytes))
	if err != nil {
		return nil, err
	}
	req.Body = io.NopCloser(bytes.NewReader(raw))
	body := map[string]any{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &body); err != nil {
			body = map[string]any{} // 非对象/非法 JSON：按空输入处理（与原 handler 的宽松语义一致）
		}
	}
	return body, nil
}

// compilePath 把 Go 1.22 路径模式编译成正则（{name} → 单段，{name...} → 剩余路径）。
func compilePath(p string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(p); {
		if p[i] == '{' {
			end := strings.IndexByte(p[i:], '}')
			if end < 0 {
				panic("gov: 路径模式括号不匹配：" + p)
			}
			name := p[i+1 : i+end]
			if strings.HasSuffix(name, "...") {
				b.WriteString("(.*)")
			} else {
				b.WriteString("([^/]+)")
			}
			i += end + 1
			continue
		}
		b.WriteString(regexp.QuoteMeta(string(p[i])))
		i++
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}

func paramNames(p string) []string {
	var names []string
	for i := 0; i < len(p); i++ {
		if p[i] != '{' {
			continue
		}
		end := strings.IndexByte(p[i:], '}')
		if end < 0 {
			break
		}
		name := strings.TrimSuffix(p[i+1:i+end], "...")
		names = append(names, name)
		i += end
	}
	return names
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}
