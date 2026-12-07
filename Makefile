# LinkSec·AutoTest AI — 常用任务入口
# 用法：make <target> [VERSION=vX.Y.Z]

VERSION ?= dev

.PHONY: help test test-go package release release-push docs

help: ## 显示可用命令
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

test: ## 后端语法/静态检查（py_compile + pyflakes）
	cd backend && python3 -m py_compile *.py && echo "py_compile OK"
	@if python3 -m pyflakes backend/*.py 2>/dev/null; then echo "pyflakes OK"; else echo "(pyflakes 未安装，跳过)"; fi

test-go: ## Go 后端测试（120s 超时 + 2 包/2 测试并行/2 线程上限；假执行器/内存后端，不跑真实命令）
	cd goserver && GOMAXPROCS=2 go test -count=1 -timeout 120s -p 2 -parallel 2 ./...

package: ## 打包部署包（VERSION=v3.9.0 make package）
	python3 scripts/package.py $(VERSION)

docs: ## 生成部署手册 docx（需 node + docx 库）
	mkdir -p docs/部署手册
	node scripts/generate_deploy_doc.js "docs/部署手册/LinkSec_AutoTest_AI_部署手册.docx"

release: ## 一键发布（版本标记/打包/手册/提交/tag）
	bash scripts/release.sh $(VERSION)

release-push: ## 一键发布并推送（触发 GitHub Actions Release）
	bash scripts/release.sh $(VERSION) --push
