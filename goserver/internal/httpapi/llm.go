package httpapi

// v4.2.0：真实 LLM 接入（openai_compatible 协议）+ 攻击链自动构建 + agent 边渗透边记录工具。
import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"linksec/goserver/internal/agentloop"
	"linksec/goserver/internal/model"
)

// ── LLM 客户端（openai_compatible；与 Python llm_providers 配置优先级一致）───
type llmConfig struct {
	Provider string
	BaseURL  string
	APIKey   string
	Model    string
	Thinking string
}

// llmConfigFromEnv 配置归一化：settings（经 cfg 传入）> 环境变量 > 供应商预设。
// provider 为 mock / anthropic（Go 侧无原生协议）时返回 nil（走 mock 回退）。
func llmConfigFromEnv(cfg *llmConfig) *llmConfig {
	presets := map[string]string{
		"glm": "https://open.bigmodel.cn/api/paas/v4", "zai": "https://api.z.ai/api/paas/v4",
		"deepseek": "https://api.deepseek.com/v1", "kimi": "https://api.moonshot.cn/v1",
		"moonshot": "https://api.moonshot.cn/v1", "openai": "https://api.openai.com/v1",
		"qwen": "https://dashscope.aliyuncs.com/compatible-mode/v1",
	}
	out := &llmConfig{}
	if cfg != nil {
		*out = *cfg
	}
	// v4.3.1：provider 支持系统设置（llm_provider），环境变量兜底
	if out.Provider == "" {
		out.Provider = os.Getenv("LLM_PROVIDER")
	}
	if out.Provider == "mock" || out.Provider == "anthropic" || out.Provider == "claude" {
		return nil
	}
	if out.BaseURL == "" {
		out.BaseURL = os.Getenv("LLM_BASE_URL")
	}
	if out.BaseURL == "" {
		out.BaseURL = presets[out.Provider]
	}
	if out.Model == "" {
		out.Model = os.Getenv("LLM_MODEL")
	}
	if out.Model == "" {
		out.Model = "glm-4.6" // 与 Python DEFAULT_MODELS[openai_compatible] 一致
	}
	if out.APIKey == "" {
		out.APIKey = os.Getenv("LLM_API_KEY")
	}
	if out.Thinking == "" {
		out.Thinking = os.Getenv("LLM_THINKING")
		if out.Thinking == "" {
			out.Thinking = "disabled"
		}
	}
	return out
}

type llmTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"parameters"`
}

type llmMsg struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type llmChatResp struct {
	Choices []struct {
		Message struct {
			Content      string `json:"content"`
			Reasoning    string `json:"reasoning_content"`
			ToolCalls    []struct {
				ID       string `json:"id"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
		TotalTokens      int `json:"total_tokens"`
	} `json:"usage"`
}

// chat 单轮对话；返回 (文本, usage)。不可用返回 ("", nil)。
func llmChat(cfg *llmConfig, system, prompt string, maxTokens int) (string, map[string]any) {
	if cfg == nil || cfg.APIKey == "" || cfg.BaseURL == "" {
		return "", nil
	}
	if cfg.Thinking == "enabled" && maxTokens < 4096 {
		maxTokens = 4096
	}
	payload := map[string]any{
		"model": cfg.Model, "max_tokens": maxTokens, "stream": false,
		"messages": []llmMsg{{Role: "system", Content: system}, {Role: "user", Content: prompt}},
	}
	if cfg.Thinking == "disabled" {
		payload["thinking"] = map[string]any{"type": "disabled"}
	}
	var resp llmChatResp
	if err := llmPostJSON(strings.TrimRight(cfg.BaseURL, "/")+"/chat/completions",
		cfg.APIKey, payload, &resp); err != nil {
		return "", nil
	}
	if len(resp.Choices) == 0 {
		return "", nil
	}
	text := strings.TrimSpace(resp.Choices[0].Message.Content)
	if text == "" && resp.Choices[0].Message.Reasoning != "" {
		return "", map[string]any{"error": "正文为空：思考过程耗尽输出预算，请设置 LLM_THINKING=disabled"}
	}
	usage := map[string]any{
		"prompt_tokens": resp.Usage.PromptTokens, "completion_tokens": resp.Usage.CompletionTokens,
		"total_tokens": resp.Usage.TotalTokens, "estimated": false,
	}
	return text, usage
}

// llmChatTools M1-4（任务 4.2）：真实供应商带工具调用的一轮对话。
// 请求体补 tools/tool_choice；解析 choices[0].message.tool_calls → agentloop.Reply。
func llmChatTools(cfg *llmConfig, system string, msgs []agentloop.Message, tools []map[string]any, maxTokens int) (agentloop.Reply, agentloop.Usage, error) {
	if cfg == nil || cfg.APIKey == "" || cfg.BaseURL == "" {
		return agentloop.Reply{}, agentloop.Usage{}, fmt.Errorf("LLM 未配置")
	}
	if cfg.Thinking == "enabled" && maxTokens < 4096 {
		maxTokens = 4096
	}
	payloadMsgs := []map[string]any{}
	if system != "" {
		payloadMsgs = append(payloadMsgs, map[string]any{"role": "system", "content": system})
	}
	for _, m := range msgs {
		pm := map[string]any{"role": m.Role, "content": m.Content}
		if len(m.ToolCalls) > 0 {
			tcs := []map[string]any{}
			for _, tc := range m.ToolCalls {
				tcs = append(tcs, map[string]any{
					"id": tc.ID, "type": "function",
					"function": map[string]any{"name": tc.Name, "arguments": string(tc.Args)},
				})
			}
			pm["tool_calls"] = tcs
		}
		if m.ToolCallID != "" {
			pm["tool_call_id"] = m.ToolCallID
		}
		payloadMsgs = append(payloadMsgs, pm)
	}
	oaTools := []map[string]any{}
	for _, t := range tools {
		oaTools = append(oaTools, map[string]any{"type": "function", "function": map[string]any{
			"name":        t["name"],
			"description": t["description"],
			"parameters":  t["parameters"],
		}})
	}
	payload := map[string]any{
		"model": cfg.Model, "max_tokens": maxTokens, "stream": false,
		"messages": payloadMsgs, "tools": oaTools, "tool_choice": "auto",
	}
	if cfg.Thinking == "disabled" {
		payload["thinking"] = map[string]any{"type": "disabled"}
	}
	var resp llmChatResp
	if err := llmPostJSON(strings.TrimRight(cfg.BaseURL, "/")+"/chat/completions",
		cfg.APIKey, payload, &resp); err != nil {
		return agentloop.Reply{}, agentloop.Usage{}, err
	}
	if len(resp.Choices) == 0 {
		return agentloop.Reply{}, agentloop.Usage{}, fmt.Errorf("LLM 空回复")
	}
	msg := resp.Choices[0].Message
	reply := agentloop.Reply{Final: strings.TrimSpace(msg.Content)}
	for _, tc := range msg.ToolCalls {
		args := []byte(tc.Function.Arguments)
		if len(args) == 0 {
			args = []byte("{}")
		}
		reply.ToolCalls = append(reply.ToolCalls, agentloop.ToolCall{
			ID: orStr(tc.ID, "call_0"), Name: tc.Function.Name, Args: args,
		})
	}
	usage := agentloop.Usage{
		In: resp.Usage.PromptTokens, Out: resp.Usage.CompletionTokens,
		Model: cfg.Model, Estimated: false,
	}
	return reply, usage, nil
}

func llmPostJSON(u, apiKey string, payload any, out any) error {
	body, _ := json.Marshal(payload)
	req, err := http.NewRequest(http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	client := &http.Client{Timeout: 120 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("LLM HTTP %d: %s", resp.StatusCode, truncStr(string(data), 200))
	}
	return json.Unmarshal(data, out)
}

// ── 攻击链自动构建（确定性 DAG，防幻觉门控）─────────────────────────────
func (s *Server) buildChainFromScan(scanID string) (map[string]any, error) {
	sc := s.engine.GetScan(scanID)
	if sc == nil {
		return nil, fmt.Errorf("扫描不存在")
	}
	if len(sc.ToolsUsed) == 0 {
		return nil, fmt.Errorf("扫描无任何工具实际执行，拒绝构建攻击链（防幻觉门控）")
	}
	if len(sc.Hosts) == 0 {
		return nil, fmt.Errorf("未发现主机，无法构建攻击链")
	}
	type edge struct{ From, To, Kind string; Weight int }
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
	for _, v := range s.engine.AllVulns() {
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
			"result": "自动构建（基于真实扫描证据）",
			"timestamp": firstNonEmpty(sc.FinishedAt, sc.StartedAt)})
	}
	level := "low"
	if risk >= 70 {
		level = "high"
	} else if risk >= 50 {
		level = "medium"
	}
	chain := map[string]any{
		"id": "auto-" + sc.ID,
		"name": fmt.Sprintf("自动攻击链 · %s · %s", sc.Target, sc.ProfileName),
		"scan_id": sc.ID, "status": "verified", "risk_level": level, "risk_score": risk,
		"auto": true, "steps": steps, "graph": map[string]any{"nodes": nodes, "edges": edges},
		"evidence": map[string]any{"tools_used": sc.ToolsUsed, "hosts": len(sc.Hosts)},
		"created_at": firstNonEmpty(sc.FinishedAt, sc.StartedAt),
	}
	s.chains.put(fmt.Sprint(chain["id"]), chain)
	return chain, nil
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
	s.Persist()
	writeJSON(w, 201, chain)
}

// ── agent 边渗透边记录工具 ───────────────────────────────────────────
func (s *Server) agentFactTools(a map[string]any) (upsert, record, getFacts func(map[string]any) string) {
	upsert = func(p map[string]any) string {
		// 绑定最近项目黑板（正式版按会话项目绑定）
		var projID string
		var proj map[string]any
		for _, raw := range s.projects.list() {
			var p map[string]any
			if jsonUnmarshal(raw, &p) == nil {
				projID, proj = fmt.Sprint(p["id"]), p
				break
			}
		}
		if projID == "" {
			return "项目黑板不可用：暂无项目（事实保留在本次会话结果中）"
		}
		facts, _ := proj["facts"].(map[string]any)
		if facts == nil {
			facts = map[string]any{}
		}
		facts[orStr(p["fact_key"], "")] = map[string]any{
			"category": orStr(p["category"], "note"),
			"summary": orStr(p["summary"], ""), "body": orStr(p["body"], ""),
			"updated_at": nowISO(),
		}
		proj["facts"] = facts
		proj["updated_at"] = nowISO()
		s.projects.put(projID, proj)
		s.Audit("project_fact", "事实落库："+orStr(p["fact_key"], ""))
		return "已写入事实 " + orStr(p["fact_key"], "")
	}
	record = func(p map[string]any) string {
		sev := orStr(p["severity"], "info")
		cvss := map[string]float64{"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 3.0, "info": 0}[sev]
		v := &model.Vuln{
			ID: genID(), Name: orStr(p["name"], ""), CVE: orStr(p["cve"], "AGENT-VERIFIED"),
			CVSS: cvss, Severity: sev, Service: "AGENT", Host: orStr(p["target"], ""),
			Description: fmt.Sprintf("%s（影响：%s）", p["poc"], p["impact"]),
			Remediation: orStr(p["remediation"], ""), Status: "confirmed",
			Source: "agent-verified",
		}
		s.engine.AddVuln(v)
		s.Audit("vuln_record", "Agent 记录已验证漏洞："+truncStr(v.Name, 60))
		return "已记录漏洞 " + v.ID + "（" + sev + "）：" + truncStr(v.Name, 60)
	}
	getFacts = func(p map[string]any) string {
		var out []string
		for _, raw := range s.projects.list() {
			var pr map[string]any
			if jsonUnmarshal(raw, &pr) != nil {
				continue
			}
			facts, _ := pr["facts"].(map[string]any)
			for k, f := range facts {
				fm, _ := f.(map[string]any)
				if cat := orStr(p["category"], ""); cat != "" && orStr(fm["category"], "") != cat {
					continue
				}
				out = append(out, fmt.Sprintf("[%v] %v: %s", k, fm["category"], truncStr(orStr(fm["summary"], ""), 120)))
			}
		}
		if len(out) == 0 {
			return "事实黑板为空"
		}
		if len(out) > 20 {
			out = out[:20] // v4.5.0：越界修复（原 out[:20] 在 len<20 时 panic）
		}
		return "事实黑板：\n" + strings.Join(out, "\n")
	}
	return
}

// ── 真实 LLM 分析接入（analyze / report 文本）─────────────────────────
var urlRe = regexp.MustCompile(`https?://\S+`)

func (s *Server) llm() *llmConfig {
	st := s.settingsSnapshot()
	cfg := &llmConfig{
		Provider: orStr(st["llm_provider"], ""),
		BaseURL:  orStr(st["llm_base_url"], ""), APIKey: orStr(st["llm_api_key"], ""),
		Model: orStr(st["llm_model"], ""), Thinking: orStr(st["llm_thinking"], ""),
	}
	return llmConfigFromEnv(cfg)
}

// agentGoalValid 目标完整性校验（IP/CIDR/域名/URL）。
var targetRe = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?|[a-zA-Z0-9.-]+\.(?:com|cn|net|org|local|lan|example|io|dev)|https?://\S+)`)

func agentGoalValid(goal string) bool { return targetRe.MatchString(goal) }

var _ = url.Parse
