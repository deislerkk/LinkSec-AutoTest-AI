# LinkSec·AutoTest AI — 常用任务入口
# 用法：make <target> [VERSION=vX.Y.Z]

VERSION ?= dev

# 测试资源阀门：包并行 / 测试并行 / Go 线程 / 堆上限 / 总时长。
# 假执行器、内存存储与假 LLM 让测试不启动 nmap、hydra、node 或真实 LLM；
# 这些限制是第二道保险，避免测试把机器拖死。
TEST_ENV = GOMAXPROCS=2 GOMEMLIMIT=768MiB GOTOOLCHAIN=local
TEST_FLAGS = -count=1 -timeout 120s -p 2 -parallel 2

.PHONY: help test test-go contract package release release-push docs

help: ## 显示可用命令
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

test: test-go ## 后端测试（Go 单元 + API 契约，资源受限）

test-go: ## Go 后端测试（120s 超时 + 2 包/2 测试并行/2 线程/768MiB 堆上限）
	cd goserver && $(TEST_ENV) go test $(TEST_FLAGS) ./...

contract: ## 重新生成 contract/api-contract.json（API 契约夹具）
	cd goserver && $(TEST_ENV) go test $(TEST_FLAGS) -p 1 -parallel 1 ./internal/httpapi -run TestAPIContract -update-contract

package: ## 打包部署包（VERSION=v3.9.0 make package）
	python3 scripts/package.py $(VERSION)

docs: ## 生成部署手册 docx（需 node + docx 库）
	mkdir -p docs/部署手册
	node scripts/generate_deploy_doc.js "docs/部署手册/LinkSec_AutoTest_AI_部署手册.docx"

release: ## 一键发布（版本标记/打包/手册/提交/tag）
	bash scripts/release.sh $(VERSION)

release-push: ## 一键发布并推送（触发 GitHub Actions Release）
	bash scripts/release.sh $(VERSION) --push
