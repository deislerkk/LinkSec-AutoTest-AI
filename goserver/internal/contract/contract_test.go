package contract

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalizePath(t *testing.T) {
	cases := map[string]string{
		"/api/health":                   "/api/health",
		"/api/users/{username}":         "/api/users/{param}",
		"/api/chains/{cid}/steps/{idx}": "/api/chains/{param}/steps/{param}",
	}
	for in, want := range cases {
		if got := NormalizePath(in); got != want {
			t.Errorf("NormalizePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMissingRoutes(t *testing.T) {
	legacy := []Route{
		{Method: "put", Path: "/api/users/{username}"},
		{Method: "POST", Path: "/api/chains/{cid}/ai-analyze"},
		{Method: "GET", Path: "/api/health"},
	}
	actual := []Route{
		{Method: "GET", Path: "/api/health"},
		{Method: "PUT", Path: "/api/users/{param}"},
	}
	missing := MissingRoutes(legacy, actual)
	if len(missing) != 1 {
		t.Fatalf("missing = %v, want one route", missing)
	}
	if missing[0].Method != "POST" || missing[0].Path != "/api/chains/{param}/ai-analyze" {
		t.Fatalf("missing route = %+v", missing[0])
	}
}

func TestDiffRoutesReportsGovernanceDrift(t *testing.T) {
	want := []Route{{Method: "POST", Path: "/api/terminal/exec", Governed: true, Action: "terminal.exec"}}
	got := []Route{{Method: "POST", Path: "/api/terminal/exec"}}
	diffs := DiffRoutes(want, got)
	if len(diffs) != 1 || !strings.Contains(diffs[0], "governed:terminal.exec") {
		t.Fatalf("diffs = %v", diffs)
	}
}

func TestCompareSampleIgnoresVolatileKeys(t *testing.T) {
	s := Sample{
		Name:   "health",
		Status: 200,
		Body: map[string]any{
			"status": "online", "timestamp": "",
		},
		IgnoreKeys: []string{"timestamp"},
	}
	if err := CompareSample(s, 200, "application/json; charset=utf-8", map[string]any{
		"status": "online", "timestamp": "2026-12-07T01:02:03",
	}); err != nil {
		t.Fatal(err)
	}
	if err := CompareSample(s, 200, "application/json", map[string]any{"status": "offline"}); err == nil {
		t.Fatal("CompareSample accepted a different body")
	}
	if err := CompareSample(s, 500, "application/json", map[string]any{"status": "online"}); err == nil {
		t.Fatal("CompareSample accepted a different status")
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "contract.json")
	in := &Fixture{
		Note:   "测试",
		Routes: []Route{{Method: "get", Path: "/api/users/{username}"}},
		Samples: []Sample{{
			Name: "health", Request: Request{Method: "GET", Path: "/api/health"},
			Status: 200, Body: map[string]any{"status": "online"},
		}},
	}
	if err := Save(path, in); err != nil {
		t.Fatal(err)
	}
	out, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Routes) != 1 || out.Routes[0].Method != "GET" ||
		out.Routes[0].Path != "/api/users/{param}" {
		t.Fatalf("routes = %+v", out.Routes)
	}
	if len(out.Samples) != 1 || out.Samples[0].Name != "health" {
		t.Fatalf("samples = %+v", out.Samples)
	}
}
