# ADR-015：零第三方依赖，配置用 JSON

## 状态
已采纳（2026-12-15）

## 背景

「授权网关」是个基础设施组件。它的价值在于**部署面小、可控**。
如果它依赖一堆第三方包（请求库、YAML 解析、模板引擎），
那么「装它」本身就是新风险。

## 决策

**只用 Python 标准库**。没有 `requests`、没有 `pyyaml`、没有 `flask`。

- HTTP 服务用 `http.server.ThreadingHTTPServer`
- 配置用 JSON（标准库 `json`），不用 YAML
- 哈希用 `hashlib`，序列化用 `json.dumps(..., sort_keys=True)`
- 没有 `packaging` 等辅助

`tools/check_deps.py` 扫 AST 强制这一点（非标准库 import 直接 FAIL）。

## 配置为什么是 JSON

YAML 的好处是有注释。但 JSON 不是不能用：

- 配置里的「理由」**写成数据**（`notes` / `description` 字段），
  `--explain` 可以把它打出来给用户看——注释做不到
- 少了 `pyyaml` 依赖
- `json` 标准库，`RuntimeConfig.from_dict` 能拒绝未知字段（拼写错误立刻报）

## 为什么 `check_deps` 必须「扫到 0 个文件就 FAIL」

同 ADR-013：检查器在什么都没检测到时报告成功 = 负资产。

## 代价

- HTTP 服务能力有限（没有路由框架）。但 policygate 只有几个端点，
  手写路由反而清晰
- 配置不能写注释，用 `notes` 数组

## 相关

- `tools/check_deps.py`
- `policygate/runtime/config.py`
- `README.md` 的「限制」段
