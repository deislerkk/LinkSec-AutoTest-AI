// LinkSec·AutoTest AI — Go 后端入口（v4.0.0 里程碑：Go 化 + Postgres）
// 测试版默认 127.0.0.1:15001（LINKSEC_GO_ADDR），与 Python 版 15000 共存。
package main

import (
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"linksec/goserver/internal/config"
	"linksec/goserver/internal/httpapi"
)

func main() {
	cfg := config.FromEnv()

	srv, err := httpapi.New(cfg)
	if err != nil {
		log.Fatalf("启动失败: %v", err)
	}
	defer srv.Close()

	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		log.Println("[go-server] 收到退出信号，持久化后退出…")
		srv.Close()
		os.Exit(0)
	}()

	log.Printf("LinkSec·AutoTest AI (Go) 已启动: http://%s （前端: %s）", cfg.Addr, cfg.StaticDir)
	if err := http.ListenAndServe(cfg.Addr, srv.Handler()); err != nil {
		log.Fatal(err)
	}
}
