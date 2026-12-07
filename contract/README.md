# API 契约夹具（Contract Fixture）

这里保存收敛后的 API 契约，不再包含任何后端实现。领域规则、治理决策、扫描
阶段与持久化只有一份实现：`goserver/`。

| 文件 | 作用 |
|------|------|
| `legacy-python-routes.json` | 已删除的 Python 基线路由清单（method + path）。 |
| `api-contract.json` | Go 后端的路由表（含治理动作）与空状态样例响应。 |

## 为什么保留它

双后端时，同一套领域规则有两份实现，加固一侧不能保证另一侧。删除 Python
执行后端后，前端与外部调用方仍然需要一个稳定的 API 承诺。夹具把这份承诺变成
数据：

- `legacy-python-routes.json` 证明收敛没有丢路由；
- `api-contract.json` 证明当前 Go 路由表、响应状态码与响应体没有意外漂移。

夹具不是第二份实现：它没有 handler、没有存储、没有治理规则。修改 API 时，
先改 Go 实现，再执行 `make contract` 重新生成夹具，并在提交里一起审阅。

## 校验与更新

```bash
# 只校验（测试默认行为，不写文件）
make test-go

# 重新生成 api-contract.json
make contract
```

测试使用内存后端与假扫描引擎，不监听端口、不启动 nmap/hydra，也不会调用真实
LLM。`make test-go` 同时限制包并行、测试并行、GOMAXPROCS、GOMEMLIMIT 与总时长。
