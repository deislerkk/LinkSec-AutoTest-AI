// Package config 环境配置：端口、数据库 DSN、签名密钥、LLM 供应商。
package config

import "os"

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
}

func FromEnv() *Config {
	c := &Config{
		Addr:        getenv("LINKSEC_GO_ADDR", "127.0.0.1:15001"),
		PGDSN:       os.Getenv("LINKSEC_PG_DSN"),
		DBPath:      getenv("LINKSEC_DB", "./data/linksec-go.db"),
		TokenSecret: os.Getenv("LINKSEC_SECRET"),
		TokenTTL:    86400,
		LLMProvider: os.Getenv("LLM_PROVIDER"),
		LLMModel:    os.Getenv("LLM_MODEL"),
		LLMAPIKey:   os.Getenv("LLM_API_KEY"),
		LLMBaseURL:  os.Getenv("LLM_BASE_URL"),
		LLMThinking: getenv("LLM_THINKING", "disabled"),
		InternalToken: os.Getenv("LINKSEC_INTERNAL_TOKEN"),
	}
	return c
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
