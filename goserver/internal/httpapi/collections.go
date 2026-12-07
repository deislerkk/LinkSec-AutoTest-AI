package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"linksec/goserver/internal/records"
	"linksec/goserver/internal/state"
)

// collections 是 15 类记录集合的唯一持有者。handler 只通过它读写记录：
// 键策略、可写字段、默认值、校验、审计与脏标记都由 records.Collection 施加，
// state.Unit 不再出现在任何 handler 里。
type collections struct {
	projects      *records.Collection
	chains        *records.Collection
	knowledge     *records.Collection
	skills        *records.Collection
	tasks         *records.Collection
	notifications *records.Collection
	approvals     *records.Collection
	c2            *records.Collection
	webshells     *records.Collection
	assets        *records.Collection
	components    *records.Collection
	bots          *records.Collection
	agents        *records.Collection
	codeAuditJobs *records.Collection
	ledger        *records.Collection
}

// recordOps 是记录集合的标准 GET/PUT/DELETE 适配器：路径参数名由调用方给出。
// 它只保留 HTTP 语义（方法分派、状态码、响应体），字段策略与错误类别由
// 记录模块给出。15 类记录共用这一份实现，而不是各自抄一遍 switch。
func recordOps(col *records.Collection, param string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := pathValue(r, param)
		switch r.Method {
		case http.MethodGet:
			rec, err := col.Get(key)
			if err != nil {
				writeRecordError(w, err)
				return
			}
			writeJSON(w, 200, rec)
		case http.MethodPut:
			var d map[string]any
			_ = readJSON(r, &d)
			rec, err := col.Update(key, d)
			if err != nil {
				writeRecordError(w, err)
				return
			}
			writeJSON(w, 200, rec)
		case http.MethodDelete:
			if err := col.Delete(key); err != nil {
				writeRecordError(w, err)
				return
			}
			writeJSON(w, 200, map[string]any{"deleted": key})
		default:
			writeJSON(w, 405, map[string]any{"error": "方法不支持"})
		}
	}
}

// writeRecordError 把记录模块的错误类别映射成 HTTP 语义：
// 不存在 → 404，字段/键不合法或键冲突 → 400，其余 → 500。
// handler 不再自己拼「取 → 404 → 改 map → 写回」的控制流。
func writeRecordError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, records.ErrNotFound):
		writeJSON(w, 404, map[string]any{"error": "不存在"})
	case errors.Is(err, records.ErrInvalid), errors.Is(err, records.ErrConflict):
		writeJSON(w, 400, map[string]any{"error": err.Error()})
	default:
		writeJSON(w, 500, map[string]any{"error": err.Error()})
	}
}

// newCollections 把「每一类记录的领域规则」集中在一处声明：
// 新增一类记录 = 加一条 Spec，不是再抄一遍 handler 里的六步 CRUD。
func newCollections(st *state.Store, audit func(event, detail string)) *collections {
	return &collections{
		projects: records.New(records.Spec{
			Unit: st.Unit("projects"), Noun: "项目", Audit: audit,
			Events: records.Events{Create: "project_create"},
			OnCreate: func(r records.Record) error {
				r["name"] = orStr(r["name"], "未命名项目")
				r["status"] = orStr(r["status"], "active")
				if r["scan_ids"] == nil {
					r["scan_ids"] = []string{}
				}
				if r["vuln_ids"] == nil {
					r["vuln_ids"] = []string{}
				}
				if r["facts"] == nil {
					r["facts"] = map[string]any{}
				}
				return nil
			},
			Describe: func(_ string, r records.Record) string {
				return "创建项目 " + fmt.Sprint(r["name"])
			},
		}),

		chains: records.New(records.Spec{
			Unit: st.Unit("chains"), Noun: "攻击链", Audit: audit,
			Events: records.Events{Create: "chain_create"},
			OnCreate: func(r records.Record) error {
				r["name"] = orStr(r["name"], "未命名攻击链")
				r["status"] = orStr(r["status"], "building")
				r["risk_level"] = orStr(r["risk_level"], "high")
				return nil
			},
			Describe: func(_ string, r records.Record) string {
				return "创建攻击链 " + fmt.Sprint(r["name"])
			},
		}),

		knowledge: records.New(records.Spec{
			Unit: st.Unit("knowledge"), Noun: "知识", Audit: audit,
			Events: records.Events{Create: "knowledge_create"},
			Describe: func(_ string, r records.Record) string {
				return "新增知识 " + orStr(r["title"], fmt.Sprint(r["id"]))
			},
		}),

		skills: records.New(records.Spec{
			Unit: st.Unit("skills"), Noun: "技能", Audit: audit,
			Events: records.Events{Create: "skill_create"},
			OnCreate: func(r records.Record) error {
				r["enabled"] = true
				return nil
			},
			Describe: func(_ string, r records.Record) string {
				return "创建技能 " + orStr(r["name"], fmt.Sprint(r["id"]))
			},
		}),

		tasks: records.New(records.Spec{
			Unit: st.Unit("tasks"), Noun: "任务", Audit: audit,
			Events: records.Events{Create: "task_create"},
			OnCreate: func(r records.Record) error {
				if r["status"] == nil {
					r["status"] = "pending"
				}
				return nil
			},
			Describe: func(_ string, r records.Record) string {
				return "创建任务 " + orStr(r["title"], fmt.Sprint(r["id"]))
			},
		}),

		notifications: records.New(records.Spec{
			Unit: st.Unit("notifications"), Noun: "通知", Audit: audit,
			Events: records.Events{Create: "notification_send"},
			OnCreate: func(r records.Record) error {
				r["sent_at"] = nowISO()
				return nil
			},
			Describe: func(_ string, r records.Record) string {
				return fmt.Sprintf("发送通知：%v（%v）", r["title"], r["channel"])
			},
		}),

		// 审批单由治理模块创建并推进状态机，事件由审批动作自己记。
		approvals: records.New(records.Spec{
			Unit: st.Unit("approvals"), Noun: "审批单",
		}),

		c2: records.New(records.Spec{
			Unit: st.Unit("c2_sessions"), Noun: "C2 会话", Audit: audit,
			Events: records.Events{Create: "c2_beacon"},
			OnCreate: func(r records.Record) error {
				r["host"] = orStr(r["host"], "unknown")
				r["os"] = orStr(r["os"], "Linux")
				r["arch"] = orStr(r["arch"], "x64")
				r["user"] = orStr(r["user"], "")
				r["alive"] = true
				r["commands"] = []any{}
				r["last_seen"] = nowISO()
				r["registered_at"] = nowISO()
				return nil
			},
			Describe: func(_ string, r records.Record) string {
				return fmt.Sprintf("新 Beacon 上线：%v @ %v", r["host"], r["ip"])
			},
		}),

		webshells: records.New(records.Spec{
			Unit: st.Unit("webshells"), Noun: "WebShell", Audit: audit,
			Events: records.Events{Create: "webshell_add"},
			OnCreate: func(r records.Record) error {
				r["url"] = orStr(r["url"], "")
				r["type"] = orStr(r["type"], "JSP")
				r["status"] = "active"
				return nil
			},
			Describe: func(_ string, r records.Record) string {
				return "登记 WebShell " + orStr(r["url"], fmt.Sprint(r["id"]))
			},
		}),

		assets: records.New(records.Spec{
			Unit: st.Unit("assets"), Noun: "资产", Audit: audit,
			Events: records.Events{Create: "asset_create"},
			OnCreate: func(r records.Record) error {
				if r["vuln_ids"] == nil {
					r["vuln_ids"] = []any{}
				}
				if r["tags"] == nil {
					r["tags"] = []any{}
				}
				return nil
			},
			Describe: func(_ string, r records.Record) string {
				return fmt.Sprintf("新增资产 %v:%v", r["type"], r["value"])
			},
		}),

		components: records.New(records.Spec{
			Unit: st.Unit("components"), Noun: "组件", Audit: audit,
			Events: records.Events{Create: "component_create"},
			OnCreate: func(r records.Record) error {
				if r["vuln_ids"] == nil {
					r["vuln_ids"] = []any{}
				}
				return nil
			},
			Describe: func(_ string, r records.Record) string {
				return fmt.Sprintf("新增组件 %v %v", r["name"], r["version"])
			},
		}),

		bots: records.New(records.Spec{
			Unit: st.Unit("bot_channels"), Noun: "机器人通道", Audit: audit,
			Events: records.Events{Create: "bot_create"},
			OnCreate: func(r records.Record) error {
				r["enabled"] = true
				return nil
			},
			Describe: func(_ string, r records.Record) string {
				return fmt.Sprintf("创建机器人通道 %v（%v）", r["name"], r["type"])
			},
		}),

		agents: records.New(records.Spec{
			Unit: st.Unit("agents"), Noun: "智能体", Audit: audit,
			// 智能体的键由客户端指定（recon / analyst / …），因此键策略同时
			// 承担 ID 校验；其余记录的键由模块生成。
			Key: func(r records.Record) (string, error) {
				id := strings.ToLower(orStr(r["id"], ""))
				if !idRe.MatchString(id) {
					return "", fmt.Errorf("智能体 ID 需为 2-32 位小写字母/数字/下划线/连字符")
				}
				return id, nil
			},
			OnCreate: func(r records.Record) error {
				if orStr(r["name"], "") == "" {
					return fmt.Errorf("智能体名称不能为空")
				}
				r["builtin"] = false
				r["enabled"] = true
				return nil
			},
			Writable: []string{"name", "role", "model", "prompt", "tools"},
			Events: records.Events{
				Create: "agent_create", Update: "agent_update", Delete: "agent_delete",
			},
			Describe: func(event string, r records.Record) string {
				switch event {
				case "agent_create":
					return fmt.Sprintf("创建智能体 %v（%v）", r["id"], r["name"])
				case "agent_update":
					return "更新智能体 " + fmt.Sprint(r["id"])
				default:
					return "删除智能体 " + fmt.Sprint(r["id"])
				}
			},
		}),

		codeAuditJobs: records.New(records.Spec{
			Unit: st.Unit("code_audit_jobs"), Noun: "审计作业", Audit: audit,
			Events: records.Events{Create: "code_audit_job"},
			Describe: func(_ string, r records.Record) string {
				return fmt.Sprintf("源码审计作业 %v：%s", r["id"], truncStr(orStr(r["requirement"], ""), 60))
			},
		}),

		ledger: records.New(records.Spec{
			Unit: st.Unit("token_records"), Noun: "Token 记录",
		}),
	}
}
