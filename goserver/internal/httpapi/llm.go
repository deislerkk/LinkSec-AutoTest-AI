package httpapi

// 攻击链自动构建与目标完整性校验。模型调用已迁移到 internal/ai：
// 这里不再有第二个 LLM 客户端，也不吞掉供应商错误。
import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// ── 攻击链自动构建（确定性 DAG，防幻觉门控）─────────────────────────────
func (s *Server) buildChainFromScan(scanID string) (map[string]any, error) {
	sc, ok := s.engine.Snapshot(scanID)
	if !ok {
		return nil, fmt.Errorf("扫描不存在")
	}
	if len(sc.ToolsUsed) == 0 {
		return nil, fmt.Errorf("扫描无任何工具实际执行，拒绝构建攻击链（防幻觉门控）")
	}
	if len(sc.Hosts) == 0 {
		return nil, fmt.Errorf("未发现主机，无法构建攻击链")
	}
	type edge struct {
		From, To, Kind string
		Weight         int
	}
	nodes := []map[string]any{}
	edges := []edge{}
	addNode := func(kind, id, label string, meta map[string]any) {
		n := map[string]any{"id": id, "kind": kind, "label": label}
		for k, v := range meta {
			n[k] = v
		}
		nodes = append(nodes, n)
	}
	addEdge := func(f, t, k string, w int) { edges = append(edges, edge{f, t, k, w}) }

	addNode("scan", "scan-root", fmt.Sprintf("扫描 %s · %s", sc.ID, sc.ProfileName),
		map[string]any{"target": sc.Target, "tools": sc.ToolsUsed})
	for _, h := range sc.Hosts {
		hid := "host-" + h.IP
		addNode("host", hid, "主机 "+h.IP+"（"+h.Hostname+"）", map[string]any{"ip": h.IP})
		addEdge("scan-root", hid, "discovers", 1)
		for _, p := range h.Ports {
			pid := fmt.Sprintf("port-%s-%d-%s", h.IP, p.Port, p.Proto)
			addNode("port", pid, fmt.Sprintf("%d/%s 开放", p.Port, p.Proto),
				map[string]any{"port": p.Port, "proto": p.Proto})
			addEdge(hid, pid, "has", 1)
			if p.Service != "" && p.Service != "unknown" {
				sid := "svc-" + pid
				addNode("service", sid, strings.TrimSpace("服务 "+p.Service+" "+p.Version),
					map[string]any{"service": p.Service, "version": p.Version})
				addEdge(pid, sid, "runs", 1)
			}
		}
	}
	sevWeight := map[string]int{"critical": 90, "high": 70, "medium": 50, "low": 30}
	risk := 40
	for _, v := range s.engine.Vulns() {
		if v.ScanID != scanID {
			continue
		}
		vid := "vuln-" + v.ID
		targetNode := "scan-root"
		for _, n := range nodes {
			if n["kind"] == "host" && n["ip"] == v.Host {
				targetNode = fmt.Sprint(n["id"])
			}
		}
		addNode("vuln", vid, fmt.Sprintf("%s（%s）", v.Name, v.CVE),
			map[string]any{"cvss": v.CVSS, "severity": v.Severity, "status": v.Status})
		addEdge(targetNode, vid, "vulnerable", 3)
		if w := sevWeight[v.Severity]; w > risk {
			risk = w
		}
		if v.Status == "exploited" || v.Status == "exploit_confirmed" || v.Status == "confirmed" {
			eid := "exploit-" + v.ID
			addNode("exploit", eid, "利用确认："+v.Name, map[string]any{"cve": v.CVE})
			addEdge(vid, eid, "enables", 2)
		}
	}
	steps := []map[string]any{}
	for _, n := range nodes {
		steps = append(steps, map[string]any{"action": n["label"], "target": sc.Target,
			"result":    "自动构建（基于真实扫描证据）",
			"timestamp": firstNonEmpty(sc.FinishedAt, sc.StartedAt)})
	}
	level := "low"
	if risk >= 70 {
		level = "high"
	} else if risk >= 50 {
		level = "medium"
	}
	chain := map[string]any{
		"id":      "auto-" + sc.ID,
		"name":    fmt.Sprintf("自动攻击链 · %s · %s", sc.Target, sc.ProfileName),
		"scan_id": sc.ID, "status": "verified", "risk_level": level, "risk_score": risk,
		"auto": true, "steps": steps, "graph": map[string]any{"nodes": nodes, "edges": edges},
		"evidence":   map[string]any{"tools_used": sc.ToolsUsed, "hosts": len(sc.Hosts)},
		"created_at": firstNonEmpty(sc.FinishedAt, sc.StartedAt),
	}
	saved, err := s.cols.chains.Save(chain)
	if err != nil {
		return nil, err
	}
	return saved, nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// handleChainAutoBuild POST /api/chains/auto-build
func (s *Server) handleChainAutoBuild(w http.ResponseWriter, r *http.Request) {
	var d struct {
		ScanID string `json:"scan_id"`
	}
	_ = readJSON(r, &d)
	chain, err := s.buildChainFromScan(d.ScanID)
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	g := chain["graph"].(map[string]any)
	s.Audit("chain_auto_build", fmt.Sprintf("自动构建攻击链 %v（%d 节点）", chain["id"], len(anySlice(g["nodes"]))))
	writeJSON(w, 201, chain)
}

// agentGoalValid 目标完整性校验（IP/CIDR/域名/URL）。
var targetRe = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?|[a-zA-Z0-9.-]+\.(?:com|cn|net|org|local|lan|example|io|dev)|https?://\S+)`)

func agentGoalValid(goal string) bool { return targetRe.MatchString(goal) }
