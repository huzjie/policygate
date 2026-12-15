# ADR-013：分层依赖方向由脚本强制，不靠 code review

## 状态
已采纳（2026-12-15）

## 背景

包有 6 层：

```
contract (0)  →  store (1)  →  engine (2)  →  runtime (3)  →  bridges (4)  →  cli (5)
                                    ↑            ↑
                                evals (3)    evals (3)（只被 cli / tools 调）
```

依赖只能向上（低 rank → 高 rank 数值，但方向是「上层依赖下层」：越高层 rank 越大，
被依赖的在下）。

code review 会被「赶时间」击穿——尤其是一行 `import` 写错了方向，
代码照样能跑（Python 不在乎循环 import），只有分层才在乎。

## 决策

`tools/check_layers.py` 扫 AST 解析所有 `import`，把每个 import 解析成
「源模块 → 目标模块」，查表判方向：

- 目标 rank 比源 rank 高（依赖了上层）→ 违规
- 同层互相 import → 允许（组内）
- 特别地：生产路径不得 import `evals`（`evals` 会被 `python -m unittest` 打进生产包）

**如果扫到的 import 数为 0 → FAIL**（而不是「0 违规 = OK」）。
检查器自己坏了却报告全绿，是最危险的情况。

## 规则

```
contract   ←  任何层都可以 import（零依赖、无状态）
store      ←  contract
engine     ←  contract, store
runtime    ←  contract, store, engine
bridges    ←  contract, store, engine, runtime
cli        ←  全部
```

`evals` 只允许被 `cli` 和 `tools/` 调用；`runtime` / `bridge` 不得 import 它。

## 代价

- 跨层需要的公共逻辑必须放到更低层（有时要挪文件）
- 静态分析不覆盖动态 import（`importlib`）——但本项目不用动态 import 做生产路径

## 现状

51 文件，132 条 import，全部合规。

## 相关

- `tools/check_layers.py`
- `scripts/verify_all.py`（把 `check_layers` 作为硬门禁）
