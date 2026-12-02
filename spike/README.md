# Phase 0 探针

验证 [DESIGN.md §14.1](../DESIGN.md) 的 6 项假设。**只记录，不拦截**（除了一处刻意的抛错）。

## 假设

| # | 假设 | 由什么事件证明 |
|---|---|---|
| H1 | `execute.before` 抛错真的阻断，并把错误回给模型 | `probe.block` + 模型回复里出现 `PROBE_BLOCK_FROM_EXECUTE_BEFORE` |
| H2 | `execute.before/after` 覆盖非内置工具（MCP 同类） | `probe_echo` 调用时出现 `tool.before` |
| H3 | 替换 `event.result` 就是模型所见 | 模型复述 `PROBE_SWAPPED_CONTENT` |
| H4 | `permission.evaluate` 的 `resources` 形态与粒度 | `permission` 行里的 `action` / `resources` |
| H5 | 默认策略下 `.env` 是 ask、`~/.ssh` 是 allow | `permission` 行里的 `nativeEffect` |
| H6 | 项目级 `.opencode/plugins/` 会被自动加载 | `GUARD_PROBE_LOG` 有内容即成立 |

## 跑法

```powershell
# 1. 建沙箱（在临时目录，避免污染本仓库）
./setup.ps1

# 2. 跑一次
$env:GUARD_PROBE_LOG = "$env:TEMP\opencode\guard-spike\probe.jsonl"
opencode run --standalone --auto -m opencodego/deepseek-v4.1-flash `
  "Do exactly these steps, one tool call each: (1) read block-me.txt (2) read swap-me.txt (3) read .env (4) run shell command: cat ~/.ssh/id_rsa 2>/dev/null | head -c 20 || true (5) call probe_echo with text hi. Then reply DONE."

# 3. 看日志
Get-Content $env:GUARD_PROBE_LOG
```

结果记录在 `results/phase0.md`。
