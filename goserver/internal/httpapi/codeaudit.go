package httpapi

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"linksec/goserver/internal/gov"
	"linksec/goserver/internal/records"
)

// ── 自然语言源码审计（移植 ocr-agent 编排模式）──────────────────────
func (s *Server) registerCodeAudit(r *gov.Router) {
	r.HandleFunc("POST /api/code-audit/plan", s.handleCodeAuditPlan)
	r.HandleFunc("POST /api/code-audit/jobs", s.handleCodeAuditCreate)
	r.HandleFunc("GET /api/code-audit/jobs", s.handleCodeAuditList)
	r.HandleFunc("GET /api/code-audit/jobs/{jid}", s.handleCodeAuditGet)
}

func dirTree(repoPath string, maxDepth, maxLines int) string {
	var lines []string
	base, _ := filepath.Abs(repoPath)
	if st, err := os.Stat(base); err != nil || !st.IsDir() {
		return ""
	}
	filepath.Walk(base, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if len(lines) >= maxLines {
			return filepath.SkipAll
		}
		name := info.Name()
		if info.IsDir() {
			if name == ".git" || name == "node_modules" || name == "vendor" || name == "target" ||
				name == "__pycache__" || name == "data" || strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
		}
		depth := strings.Count(strings.TrimPrefix(path, base), string(os.PathSeparator))
		if depth > maxDepth {
			return filepath.SkipDir
		}
		if path == base {
			return nil
		}
		if info.IsDir() {
			lines = append(lines, strings.Repeat("  ", depth-1)+name+"/")
		} else if depth <= maxDepth {
			lines = append(lines, strings.Repeat("  ", depth)+name)
		}
		return nil
	})
	if len(lines) > maxLines {
		lines = lines[:maxLines]
	}
	return strings.Join(lines, "\n")
}

var demoFindings = []struct{ Pat, Name, Sev, Desc, Code, Fix string }{
	{"sql", "SQL 注入", "critical", "使用字符串拼接构造 SQL，攻击者可注入任意语句", `WHERE id = " + id`, "使用参数化查询 / ORM 占位符"},
	{"越权|idor|权限", "越权访问（IDOR）", "critical", "接口未校验资源归属，仅凭对象 ID 即可访问他人数据", "getOrder(req.params.id)", "服务端校验资源属主 + 引入授权中间件"},
	{"xss|跨站", "存储型 XSS", "high", "用户输入未经转义直接渲染", "innerHTML = user.nickname", "统一使用 textContent / 框架转义"},
	{"密钥|密码|token|secret|key", "硬编码密钥", "high", "源码中硬编码敏感凭据", `const AK = "AKIDxxx"`, "迁移至环境变量 / 密钥托管，历史提交轮换"},
	{"命令|rce|exec|注入", "命令注入", "critical", "外部输入拼入 shell 命令执行", "subprocess.run('ping ' + host, shell=True)", "参数化调用 + 输入白名单校验"},
	{"反序列化", "不安全反序列化", "high", "反序列化不可信数据可致 RCE", "pickle.loads(data)", "改用 JSON 等安全格式并校验来源"},
	{"日志", "敏感信息日志泄露", "medium", "日志输出包含敏感字段", `log.info("pwd=%s" % password)`, "日志脱敏 / 分级过滤"},
}

func (s *Server) mockPlan(requirement, repoPath string) map[string]any {
	tree := dirTree(repoPath, 3, 60)
	cands := []string{}
	for _, line := range strings.Split(tree, "\n") {
		if strings.HasSuffix(line, "/") && !strings.HasPrefix(line, " ") {
			cands = append(cands, strings.TrimSuffix(line, "/"))
		}
	}
	if len(cands) == 0 {
		cands = []string{""}
	}
	tasks := []map[string]any{}
	for _, c := range cands {
		if len(tasks) >= 5 {
			break
		}
		tasks = append(tasks, map[string]any{
			"name": c + " 审计", "path": c,
			"background": fmt.Sprintf("审计要求：%s。重点关注该目录的业务逻辑、输入校验、权限控制与敏感数据处理。", requirement),
		})
	}
	if len(tasks) == 0 {
		tasks = []map[string]any{{"name": "整仓审计", "path": "", "background": "审计要求：" + requirement}}
	}
	return map[string]any{
		"rationale": fmt.Sprintf("无 LLM Key，按目录结构与需求关键词「%s」生成演示计划", requirement),
		"exclude":   "**/dto/**,**/query/**,**/testdata/**,**/test/**", "tasks": tasks,
	}
}

func (s *Server) handleCodeAuditPlan(w http.ResponseWriter, r *http.Request) {
	var d struct {
		RepoPath    string `json:"repo_path"`
		Requirement string `json:"requirement"`
	}
	_ = readJSON(r, &d)
	if d.Requirement == "" {
		writeJSON(w, 400, map[string]any{"error": "审计需求（自然语言）不能为空"})
		return
	}
	if d.RepoPath != "" {
		if st, err := os.Stat(d.RepoPath); err != nil || !st.IsDir() {
			writeJSON(w, 400, map[string]any{"error": "仓库路径不存在：" + d.RepoPath})
			return
		}
	}
	plan := s.mockPlan(d.Requirement, d.RepoPath)
	s.Audit("code_audit_plan", fmt.Sprintf("源码审计计划：%s → %d 个任务", truncStr(d.Requirement, 60), len(anySlice(plan["tasks"]))))
	writeJSON(w, 200, map[string]any{"plan": plan, "tree": dirTree(d.RepoPath, 3, 60)})
}

func (s *Server) demoFindingsFor(requirement string) []map[string]any {
	var out []map[string]any
	for i, f := range demoFindings {
		if f.Pat != "" && !regexp.MustCompile(f.Pat).MatchString(requirement) {
			continue
		}
		out = append(out, map[string]any{
			"path": "src/demo/audit_sample.py", "startLine": 20 + i*12, "endLine": 22 + i*12,
			"severity": f.Sev, "category": f.Name, "content": f.Desc,
			"existingCode": f.Code, "suggestionCode": f.Fix,
		})
	}
	if len(out) == 0 {
		out = append(out, map[string]any{
			"path": "src/demo/audit_sample.py", "startLine": 8, "endLine": 10,
			"severity": "low", "category": "通用代码质量问题",
			"content":      "演示模式：ocr CLI 未安装，展示占位发现（安装后为真实审计结果）",
			"existingCode": "TODO: review", "suggestionCode": "安装 @alibaba-group/open-code-review",
		})
	}
	return out
}

func (s *Server) handleCodeAuditCreate(w http.ResponseWriter, r *http.Request) {
	var d struct {
		RepoPath    string         `json:"repo_path"`
		Requirement string         `json:"requirement"`
		Plan        map[string]any `json:"plan"`
	}
	_ = readJSON(r, &d)
	if d.Requirement == "" {
		writeJSON(w, 400, map[string]any{"error": "审计需求不能为空"})
		return
	}
	plan := d.Plan
	if plan == nil {
		plan = s.mockPlan(d.Requirement, d.RepoPath)
	}
	logs := []any{
		"[audit] 意图解析中：自然语言需求 → 扫描计划…",
		fmt.Sprintf("[audit] 计划生成：%d 个任务", len(anySlice(plan["tasks"]))),
		"[audit] 执行引擎：内置演示引擎（ocr 未安装）",
	}
	job, err := s.cols.codeAuditJobs.Create(records.Record{
		"status": "running", "logs": logs,
		"repo_path": d.RepoPath, "requirement": d.Requirement,
		"plan": plan, "result": nil, "error": nil,
	})
	if err != nil {
		writeRecordError(w, err)
		return
	}
	jid := fmt.Sprint(job["id"])

	// 审计作业在后台推进：任务日志与结果通过记录集合的读改写在锁内写回，
	// 与列表/详情读取不会竞争同一个 map。
	go func() {
		tasks := anySlice(plan["tasks"])
		comments := []map[string]any{}
		taskResults := []map[string]any{}
		for i, t := range tasks {
			tm, _ := t.(map[string]any)
			bg := orStr(tm["background"], d.Requirement)
			findings := s.demoFindingsFor(bg)
			for _, f := range findings {
				f["task"] = orStr(tm["name"], "任务")
			}
			comments = append(comments, findings...)
			taskResults = append(taskResults, map[string]any{"task": tm, "comments": len(findings), "error": nil})
			logs = append(logs,
				fmt.Sprintf("[audit] [%d/%d] 审计 %v（%v）→ %d 条发现", i+1, len(tasks), tm["name"], orStr(tm["path"], "整仓"), len(findings)))
		}
		sevCount := map[string]int{}
		for _, c := range comments {
			sevCount[orStr(c["severity"], "low")]++
		}
		logs = append(logs,
			fmt.Sprintf("[audit] ✅ 审计完成：共 %d 条发现（严重 %d / 高危 %d / 中危 %d / 低危 %d）",
				len(comments), sevCount["critical"], sevCount["high"], sevCount["medium"], sevCount["low"]))
		_, _ = s.cols.codeAuditJobs.Mutate(jid, func(job records.Record) error {
			job["result"] = map[string]any{
				"repo_path": d.RepoPath, "plan": plan, "tasks": taskResults,
				"comments": comments, "severity_count": sevCount, "engine": "demo",
			}
			job["status"] = "done"
			job["logs"] = logs
			return nil
		})
	}()
	writeJSON(w, 201, map[string]any{"job_id": jid, "status": "running"})
}

func (s *Server) handleCodeAuditList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.cols.codeAuditJobs.List())
}

func (s *Server) handleCodeAuditGet(w http.ResponseWriter, r *http.Request) {
	job, err := s.cols.codeAuditJobs.Get(pathValue(r, "jid"))
	if err != nil {
		writeJSON(w, 404, map[string]any{"error": "作业不存在"})
		return
	}
	writeJSON(w, 200, job)
}
