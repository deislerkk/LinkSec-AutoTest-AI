# LinkSec·AutoTest AI

## Agent skills

### Issue tracker

Issues are markdown files under `issues/<feature-slug>/`, committed to git. See `docs/agents/issue-tracker.md`.

### Triage labels

Defaults: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `GLOSSARY.md` + `docs/adr/` at the repo root. See `docs/agents/domain.md`.

## 测试

所有 Go 测试走 `make test`：它限制包并行、测试并行、线程数、堆上限与总时长
（`-p 2 -parallel 2`、`GOMAXPROCS=2`、`GOMEMLIMIT=768MiB`、`-timeout 120s`）。
测试本身也不启动真实工具、真实 LLM 或真实外部存储：扫描用 `scannertest` 假
执行器，工具用假 provider，HTTP 用内存后端。新增测试遵守同样约束，并给假后端
设置记录数上限（见 `state` / `records` / `httpapi` 的测试夹具）。
