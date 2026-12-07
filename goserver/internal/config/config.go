// Package config 环境配置：端口、数据库 DSN、签名密钥、LLM 供应商。
package config

import (
	"os"
	"strconv"
)

type Config struct {
	Addr        string // 监听地址（默认 127.0.0.1:15001，测试版与 Python 版共存）
	PGDSN       string // LINKSEC_PG_DSN：存在则使用 Postgres 后端
	DBPath      string // LINKSEC_DB：SQLite 文件路径（默认 ./data/linksec-go.db）
	TokenSecret string // LINKSEC_SECRET：token 签名密钥
	TokenTTL    int64  // 令牌有效期（秒，默认 86400）
	CORSOrigins []string
	LLMProvider string
	LLMModel    string
	LLMAPIKey   string
	LLMBaseURL  string
	LLMThinking string
	StaticDir   string // 前端静态目录（可选）
	// v4.3.0（M2）：内部服务间调用令牌（Python 后端经 /api/tools* 转发 MCP 时使用）
	InternalToken string
	// FlushMS 后台脏记录落盘间隔（毫秒）；0 表示关闭后台落盘（请求结束仍会 flush）。
	FlushMS int
}

func FromEnv() *Config {
	c := &Config{
		Addr:          getenv("LINKSEC_GO_ADDR", "127.0.0.1:15001"),
		PGDSN:         os.Getenv("LINKSEC_PG_DSN"),
		DBPath:        getenv("LINKSEC_DB", "./data/linksec-go.db"),
		TokenSecret:   os.Getenv("LINKSEC_SECRET"),
		TokenTTL:      86400,
		LLMProvider:   os.Getenv("LLM_PROVIDER"),
		LLMModel:      os.Getenv("LLM_MODEL"),
		LLMAPIKey:     os.Getenv("LLM_API_KEY"),
		LLMBaseURL:    os.Getenv("LLM_BASE_URL"),
		LLMThinking:   getenv("LLM_THINKING", "disabled"),
		InternalToken: os.Getenv("LINKSEC_INTERNAL_TOKEN"),
		FlushMS:       getenvInt("LINKSEC_FLUSH_MS", 1000),
	}
	return c
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func getenvInt(k string, def int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			return n
		}
	}
	return def
}
