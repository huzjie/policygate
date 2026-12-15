# ADR-014：自检用注册表，不用 if 链；空注册表直接抛错

## 状态
已采纳（2026-12-15）

## 背景

`policygate doctor` 要跑 60 项自检（真写库、真求值、真跑审批）。
两种组织方式：

1. 一个大函数里一串 `if`/`checks.append(...)`
2. 注册表：每个检查是 `@register("组: 名称")` 装饰的函数，`doctor()` 跑全部

## 决策

**注册表 + 装饰器**：

```python
from ..registry import register as reg

@reg("engine: evaluator")
def check_fail_closed():
    ...
```

`DOCTOR_REGISTRY` 是 dict，`run_all()` 遍历执行。
**空注册表 → 直接 `raise RuntimeError`**（「静默全绿比没有检查器更糟」）。

组（groups）拆成 5 个文件：

| 文件 | 组 |
|---|---|
| `g_contract.py` | 模型、通配、四值、角色 |
| `g_ops.py` | 条件运算符 |
| `g_evaluator.py` | 求值器与匹配 |
| `g_store.py` | 存储、审计链、审批、会话 |
| `g_gate.py` | 门面、预算、replay |

## 理由

**可读性**：60 项检查混在一个文件里，失败时定位要翻很久。
失败信息带组名 → 直接知道该看哪个文件。

**可扩展**：加检查 = 加一个函数 + 一个装饰器，不用改 `doctor()` 本体。

**防静默失效**：注册表为空时抛错，避免「打包漏了 evals 包 → 0 项检查 →
全绿」这种「检查器说自己 ok 实际什么都没查」。

## 每个检查是真断言

不是「文件存在」之类的浅层检查。例如：

- 真的写数据进去看会不会被读到
- 真的构造跳号审计链看 `verify_chain` 能不能检出
- 真的往另一个 scope 写看是否隔离

## 代价

- 装饰器注册的顺序不保证（dict 插入序有保证，但用 `sorted` 更稳）
- 注册表是模块级全局状态——测试时要注意清理（`registry.clear()`）

## 相关

- `policygate/evals/registry.py`
- `policygate/evals/groups/`
- `policygate/evals/__init__.py:doctor`
