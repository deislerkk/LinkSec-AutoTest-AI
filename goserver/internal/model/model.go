// Package model 定义 Go 后端核心数据结构（与 Python 版 REST 契约对齐，前端零改动）。
package model

import "encoding/json"

// User 平台用户（对应 rbac 用户记录）。
// 注意：PwdHash 参与持久化（pwd_hash）但绝不通过 API 返回（API 用 PublicUser 视图）。
type User struct {
	ID            string `json:"id"`
	Username      string `json:"username"`
	Name          string `json:"name"`
	Role          string `json:"role"`
	Status        string `json:"status"`
	MustChangePwd bool   `json:"must_change_password"`
	CreatedAt     string `json:"created_at"`
	LastLogin     string `json:"last_login"`
	PwdHash       string `json:"pwd_hash,omitempty"`
}

// PublicUser 公开视图（不含密码哈希）。
func PublicUser(u *User) map[string]any {
	return map[string]any{
		"id": u.ID, "username": u.Username, "name": u.Name, "role": u.Role,
		"status": u.Status, "must_change_password": u.MustChangePwd,
		"created_at": u.CreatedAt, "last_login": u.LastLogin,
	}
}

// Role 角色定义。
type Role struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Perms     []string `json:"perms"`
	Builtin   bool     `json:"builtin"`
	CreatedAt string   `json:"created_at,omitempty"`
}

// Scan 扫描任务（与 scanner.ScanEngine._scans 记录对齐）。
type Scan struct {
	ID            string          `json:"id"`
	Target        string          `json:"target"`
	Profile       string          `json:"profile"`
	ProfileName   string          `json:"profile_name"`
	Status        string          `json:"status"` // running/stopped/completed/completed_with_warnings/failed/interrupted
	Progress      int             `json:"progress"`
	Stages        []ScanStage     `json:"stages"`
	Logs          []LogEntry      `json:"logs"`
	Hosts         []Host          `json:"hosts"`
	VulnIDs       []string        `json:"vuln_ids"`
	RiskScore     float64         `json:"risk_score"`
	ToolsUsed     []string        `json:"tools_used"`
	SkippedStages []string        `json:"skipped_stages"`
	Warnings      int             `json:"warnings"`
	StartedAt     string          `json:"started_at"`
	FinishedAt    string          `json:"finished_at,omitempty"`
	// 运行态内部字段
	Stop bool `json:"-"`
}

// ScanStage 扫描阶段条目。
type ScanStage struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Status     string `json:"status"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at,omitempty"`
}

// LogEntry 扫描日志行。
type LogEntry struct {
	TS      string `json:"ts"`
	Level   string `json:"level"` // info/ok/run/warn/err
	Message string `json:"message"`
}

// Host 发现的主机。
type Host struct {
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	Ports    []Port `json:"ports"`
}

// Port 主机端口。
type Port struct {
	Port    int    `json:"port"`
	Proto   string `json:"proto"`
	Service string `json:"service"`
	Version string `json:"version"`
}

// Vuln 漏洞记录。
type Vuln struct {
	ID           string  `json:"id"`
	ScanID       string  `json:"scan_id"`
	Name         string  `json:"name"`
	CVE          string  `json:"cve"`
	CVSS         float64 `json:"cvss"`
	Severity     string  `json:"severity"`
	Service      string  `json:"service"`
	Host         string  `json:"host"`
	Description  string  `json:"description"`
	Remediation  string  `json:"remediation"`
	Status       string  `json:"status"`
	Source       string  `json:"source"`
	DiscoveredAt string  `json:"discovered_at"`
}

// Settings 系统设置（JSON 快照语义：任意键值，兼容 Python 版）。
type Settings map[string]any

// MustJSON 序列化为 JSON 字符串（用于存储）。
func MustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
