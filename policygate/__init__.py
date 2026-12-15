"""PolicyGate —— 智能体工具调用的确定性授权网关。

零第三方依赖，单文件 SQLite。核心思想：把「这个 agent 能不能做这件事」
从提示词挪进确定性策略引擎——模型可以想做什么，网关决定放不放行。

分层（依赖只能向上）::

    contract (0)  纯数据与纯函数
      store (1)   SQLite 落盘
      engine (2)  策略求值
      runtime (3) 编排：门面、会话、审批、回放
      bridges (4) 对外：MCP stdio / HTTP / 适配器
      cli (5)     命令行
    evals (3)     自检与评测（只被 cli / tools 调用，生产路径不得 import）
"""

__version__ = "1.0.0"
__all__ = ["__version__"]
