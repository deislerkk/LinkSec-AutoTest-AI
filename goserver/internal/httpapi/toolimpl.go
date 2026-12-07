package httpapi

// 内部工具的领域实现：只接收解码后的参数与 context，不解析 HTTP。
// 每个实现对应工具目录中的一条注册（toolcatalog.go）。
import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"linksec/goserver/internal/model"
	"linksec/goserver/internal/scanner"
)

func (s *Server) toolNmapScan(ctx context.Context, args map[string]any) (string, error) {
	target := strings.TrimSpace(orStr(args["target"], ""))
	if target == "" {
		return "", errors.New("target 不能为空")
	}
	if strings.Contains(target, "://") || targetRe.FindString(target) != target {
		return "", fmt.Errorf("target 需为 IP / CIDR / 域名：%s", target)
	}
	profile := orStr(args["profile"], "quick_recon")
	if _, ok := scanner.Profiles[profile]; !ok {
		return "", fmt.Errorf("未知扫描配置：%s", profile)
	}
	run := s.engine.Start(scanner.Request{Target: target, Profile: profile})
	sc := run.Wait(ctx)
	if sc.Status == "running" || sc.Status == "pending" {
		return fmt.Sprintf("扫描 %s 仍在运行（等待超时）：目标 %s，用 get_scan 查询进度", run.ID, target), nil
	}
	return fmt.Sprintf("扫描 %s 完成：%s，主机 %d 台，漏洞 %d 个，风险 %.1f/10，实际执行工具 %d 项",
		run.ID, sc.ProfileName, len(sc.Hosts), len(sc.VulnIDs), sc.RiskScore, len(sc.ToolsUsed)), nil
}

func (s *Server) toolListAssets(context.Context, map[string]any) (string, error) {
	out := []map[string]any{}
	for _, raw := range s.assets.List() {
		var a map[string]any
		if jsonUnmarshal(raw, &a) != nil {
			continue
		}
		out = append(out, a)
		if len(out) >= 100 {
			break
		}
	}
	if len(out) == 0 {
		return "资产台账为空", nil
	}
	blob, err := json.Marshal(out)
	if err != nil {
		return "", err
	}
	return string(blob), nil
}

func (s *Server) toolGetScan(_ context.Context, args map[string]any) (string, error) {
	id := orStr(args["scan_id"], "")
	if id == "" {
		return "", errors.New("scan_id 不能为空")
	}
	sc, ok := s.engine.Snapshot(id)
	if !ok {
		return "", fmt.Errorf("扫描不存在：%s", id)
	}
	// 日志不随工具结果返回：日志可能很长，进度由阶段与主机表达。
	blob, err := json.Marshal(map[string]any{
		"id": sc.ID, "target": sc.Target, "profile_name": sc.ProfileName,
		"status": sc.Status, "progress": sc.Progress, "stages": sc.Stages,
		"hosts": sc.Hosts, "vuln_ids": sc.VulnIDs, "risk_score": sc.RiskScore,
		"tools_used": sc.ToolsUsed, "skipped_stages": sc.SkippedStages,
		"warnings": sc.Warnings, "started_at": sc.StartedAt, "finished_at": sc.FinishedAt,
	})
	if err != nil {
		return "", err
	}
	return string(blob), nil
}

func (s *Server) toolCreateReport(_ context.Context, args map[string]any) (string, error) {
	id := orStr(args["scan_id"], "")
	if id == "" || id == "latest" {
		scans := s.engine.Snapshots()
		if len(scans) == 0 {
			return "", errors.New("暂无扫描任务，无法生成报告")
		}
		id = scans[len(scans)-1].ID
	}
	md, ok := s.genReport(id)
	if !ok {
		return "", fmt.Errorf("扫描不存在：%s", id)
	}
	return md, nil
}

// projectForFacts 绑定最近项目黑板（正式版按会话项目绑定）。
func (s *Server) projectForFacts() (string, map[string]any) {
	for _, raw := range s.projects.List() {
		var p map[string]any
		if jsonUnmarshal(raw, &p) == nil {
			return fmt.Sprint(p["id"]), p
		}
	}
	return "", nil
}

func (s *Server) toolUpsertProjectFact(_ context.Context, args map[string]any) (string, error) {
	key := orStr(args["fact_key"], "")
	if key == "" {
		return "", errors.New("fact_key 不能为空")
	}
	projID, proj := s.projectForFacts()
	if projID == "" {
		return "", errors.New("项目黑板不可用：暂无项目")
	}
	facts, _ := proj["facts"].(map[string]any)
	if facts == nil {
		facts = map[string]any{}
	}
	facts[key] = map[string]any{
		"category": orStr(args["category"], "note"),
		"summary":  orStr(args["summary"], ""), "body": orStr(args["body"], ""),
		"updated_at": nowISO(),
	}
	proj["facts"] = facts
	proj["updated_at"] = nowISO()
	s.projects.Put(projID, proj)
	s.Audit("project_fact", "事实落库："+key)
	return "已写入事实 " + key + "（项目 " + projID + "）", nil
}

func (s *Server) toolRecordVulnerability(_ context.Context, args map[string]any) (string, error) {
	name := orStr(args["name"], "")
	if name == "" {
		return "", errors.New("name 不能为空")
	}
	sev := orStr(args["severity"], "info")
	cvssBySev := map[string]float64{"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 3.0, "info": 0}
	cvss, ok := cvssBySev[sev]
	if !ok {
		return "", fmt.Errorf("非法严重度：%s", sev)
	}
	v := &model.Vuln{
		ID: genID(), Name: name, CVE: orStr(args["cve"], "AGENT-VERIFIED"),
		CVSS: cvss, Severity: sev, Service: "AGENT", Host: orStr(args["target"], ""),
		Description: fmt.Sprintf("%s（影响：%s）", args["poc"], args["impact"]),
		Remediation: orStr(args["remediation"], ""), Status: "confirmed",
		Source: "agent-verified",
	}
	s.engine.AddVuln(v)
	s.Audit("vuln_record", "Agent 记录已验证漏洞："+truncStr(v.Name, 60))
	return "已记录漏洞 " + v.ID + "（" + sev + "）：" + truncStr(v.Name, 60), nil
}

func (s *Server) toolGetFacts(_ context.Context, args map[string]any) (string, error) {
	category := orStr(args["category"], "")
	var out []string
	for _, raw := range s.projects.List() {
		var pr map[string]any
		if jsonUnmarshal(raw, &pr) != nil {
			continue
		}
		facts, _ := pr["facts"].(map[string]any)
		for k, f := range facts {
			fm, _ := f.(map[string]any)
			if category != "" && orStr(fm["category"], "") != category {
				continue
			}
			out = append(out, fmt.Sprintf("[%v] %v: %s", k, fm["category"], truncStr(orStr(fm["summary"], ""), 120)))
		}
	}
	if len(out) == 0 {
		return "事实黑板为空", nil
	}
	sort.Strings(out)
	if len(out) > 20 {
		out = out[:20]
	}
	return "事实黑板：\n" + strings.Join(out, "\n"), nil
}
