package httpapi

import (
	"encoding/json"
	"flag"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"linksec/goserver/internal/contract"
	"linksec/goserver/internal/gov"
)

// updateContract 重新生成 contract/api-contract.json。
// 默认关闭：契约变更必须显式执行 `make contract`，避免普通测试静默改写夹具。
var updateContract = flag.Bool("update-contract", false, "regenerate contract/api-contract.json")

// contractSampleSpec 是样例请求声明；生成时从真实 handler 取状态码/响应体，
// 比对时忽略时间戳、随机 ID 等非契约字段。
var contractSampleSpecs = []contract.Sample{
	{Name: "health", Request: contract.Request{Method: "GET", Path: "/api/health"},
		// version 随发布变更，不属于 API 形状契约；timestamp 是运行时值。
		IgnoreKeys: []string{"timestamp", "version"}},
	{Name: "dashboard", Request: contract.Request{Method: "GET", Path: "/api/dashboard"}},
	{Name: "settings", Request: contract.Request{Method: "GET", Path: "/api/settings"}},
	{Name: "roles", Request: contract.Request{Method: "GET", Path: "/api/roles"}},
	{Name: "roles-catalog", Request: contract.Request{Method: "GET", Path: "/api/roles/catalog"}},
	{Name: "users", Request: contract.Request{Method: "GET", Path: "/api/users"},
		IgnoreKeys: []string{"created_at", "last_login"}},
	{Name: "scans", Request: contract.Request{Method: "GET", Path: "/api/scans"}},
	{Name: "vulnerabilities", Request: contract.Request{Method: "GET", Path: "/api/vulnerabilities"}},
	{Name: "projects", Request: contract.Request{Method: "GET", Path: "/api/projects"}},
	{Name: "chains", Request: contract.Request{Method: "GET", Path: "/api/chains"}},
	{Name: "knowledge", Request: contract.Request{Method: "GET", Path: "/api/knowledge"}},
	{Name: "skills", Request: contract.Request{Method: "GET", Path: "/api/skills"}},
	{Name: "tasks", Request: contract.Request{Method: "GET", Path: "/api/tasks"}},
	{Name: "notifications", Request: contract.Request{Method: "GET", Path: "/api/notifications"}},
	{Name: "agents", Request: contract.Request{Method: "GET", Path: "/api/agents"},
		// 记录模块统一维护创建/更新时的时间戳，二者都不是 API 形状契约。
		IgnoreKeys: []string{"created_at", "updated_at"}},
	{Name: "agents-runs", Request: contract.Request{Method: "GET", Path: "/api/agents/runs"}},
	{Name: "assets", Request: contract.Request{Method: "GET", Path: "/api/assets"}},
	{Name: "assets-stats", Request: contract.Request{Method: "GET", Path: "/api/assets/stats"}},
	{Name: "components", Request: contract.Request{Method: "GET", Path: "/api/components"}},
	{Name: "components-stats", Request: contract.Request{Method: "GET", Path: "/api/components/stats"}},
	{Name: "approvals", Request: contract.Request{Method: "GET", Path: "/api/approvals"}},
	{Name: "c2-sessions", Request: contract.Request{Method: "GET", Path: "/api/c2/sessions"}},
	{Name: "webshells", Request: contract.Request{Method: "GET", Path: "/api/webshells"}},
	{Name: "bots-types", Request: contract.Request{Method: "GET", Path: "/api/bots/types"}},
	{Name: "bots-channels", Request: contract.Request{Method: "GET", Path: "/api/bots/channels"}},
	{Name: "tools", Request: contract.Request{Method: "GET", Path: "/api/tools"}},
	{Name: "tools-status", Request: contract.Request{Method: "GET", Path: "/api/tools/status"}},
	{Name: "tools-evidence", Request: contract.Request{Method: "GET", Path: "/api/tools/evidence"}},
	{Name: "storage-info", Request: contract.Request{Method: "GET", Path: "/api/storage/info"}},
	{Name: "audit", Request: contract.Request{Method: "GET", Path: "/api/audit"}},
	{Name: "ai-token-stats", Request: contract.Request{Method: "GET", Path: "/api/ai/tokens/stats"}},
	{Name: "code-audit-jobs", Request: contract.Request{Method: "GET", Path: "/api/code-audit/jobs"}},
	{Name: "auth-me-unauthorized", Request: contract.Request{Method: "GET", Path: "/api/auth/me"}},
	{Name: "login-failure", Request: contract.Request{
		Method: "POST", Path: "/api/auth/login",
		Body: map[string]any{"username": "nobody", "password": "wrong-password"},
	}},
}

// TestAPIContract 是收敛后的契约闸门：
//  1. Go 路由表必须覆盖 Python 基线留下的每个 method + path；
//  2. 当前路由（含治理动作）必须与夹具一致；
//  3. 每个样例响应的状态码、Content-Type 与响应体必须与夹具一致。
//
// 全程用内存后端 + 假扫描引擎，不监听端口、不启动任何真实工具。
func TestAPIContract(t *testing.T) {
	s, _ := newPersistenceServer(t)
	setGovernanceSettings(t, s, map[string]any{"auth_enabled": false})
	h := s.Handler()

	routes := apiRoutes(s.Routes())
	legacy, err := contract.Load(contractPath("legacy-python-routes.json"))
	if err != nil {
		t.Fatal(err)
	}
	if missing := contract.MissingRoutes(legacy.Routes, routes); len(missing) > 0 {
		t.Fatalf("Python 基线路由在 Go 侧缺失（收敛会破坏前端契约）：%v", missing)
	}

	if *updateContract {
		samples := make([]contract.Sample, 0, len(contractSampleSpecs))
		for _, spec := range contractSampleSpecs {
			got := runContractSample(t, h, spec)
			spec.Status, spec.ContentType = got.status, got.contentType
			spec.Body = contract.NormalizeBody(got.body, spec.IgnoreKeys)
			samples = append(samples, spec)
		}
		fixture := &contract.Fixture{
			Note:    "Go 单一执行后端的 API 契约：路由表 + 空状态样例响应。由 make contract 生成。",
			Routes:  routes,
			Samples: samples,
		}
		if err := contract.Save(contractPath("api-contract.json"), fixture); err != nil {
			t.Fatal(err)
		}
		return
	}

	fixture, err := contract.Load(contractPath("api-contract.json"))
	if err != nil {
		t.Fatal(err)
	}
	if diffs := contract.DiffRoutes(fixture.Routes, routes); len(diffs) > 0 {
		t.Fatalf("路由契约漂移（执行 make contract 更新夹具）：\n%s", strings.Join(diffs, "\n"))
	}
	wantNames := map[string]bool{}
	for _, spec := range contractSampleSpecs {
		wantNames[spec.Name] = true
	}
	for _, sample := range fixture.Samples {
		if !wantNames[sample.Name] {
			t.Fatalf("夹具多出未声明的样例 %q（执行 make contract 更新夹具）", sample.Name)
		}
		delete(wantNames, sample.Name)
	}
	if len(wantNames) > 0 {
		t.Fatalf("夹具缺少声明的样例 %v（执行 make contract 更新夹具）", wantNames)
	}
	for _, sample := range fixture.Samples {
		got := runContractSample(t, h, sample)
		if err := contract.CompareSample(sample, got.status, got.contentType, got.body); err != nil {
			t.Fatal(err)
		}
	}
}

func contractPath(name string) string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		panic("contract: 无法定位测试文件")
	}
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "contract", name)
}

func apiRoutes(in []gov.RouteInfo) []contract.Route {
	out := []contract.Route{}
	for _, r := range in {
		if !strings.HasPrefix(r.Path, "/api/") {
			continue
		}
		out = append(out, contract.Route{
			Method: r.Method, Path: r.Path, Governed: r.Governed, Action: r.Action,
		})
	}
	return out
}

func runContractSample(t *testing.T, h http.Handler, sample contract.Sample) struct {
	status      int
	contentType string
	body        any
} {
	t.Helper()
	w := callJSON(t, h, sample.Request.Method, sample.Request.Path, "", sample.Request.Body, nil)
	var body any
	if w.Body.Len() > 0 {
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s: decode %q: %v", sample.Name, w.Body.String(), err)
		}
	}
	return struct {
		status      int
		contentType string
		body        any
	}{w.Code, w.Header().Get("Content-Type"), body}
}
