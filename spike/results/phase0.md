# Phase 0 实测结果

- 日期：2026-12-02
- 宿主：opencode v2.4.3（`--standalone` 私有 server）
- 模型：`opencodego/deepseek-v4.1-flash`
- 探针：`spike/probe/index.ts`（项目级插件，日志 `GUARD_PROBE_LOG`）
- 结论：**6 项假设全部验证完毕，其中 2 项改变了设计**

## 一、假设结论

| # | 假设 | 结论 | 证据 |
|---|---|---|---|
| H1 | `execute.before` 抛错真的阻断，并把错误回给模型 | ✅ 成立 | 模型回复 `block-me.txt — blocked by the harness (PROBE_BLOCK_FROM_EXECUTE_BEFORE)` |
| H2 | `execute.before/after` 覆盖非内置工具（MCP 同类） | ✅ 成立（代理验证） | `probe_echo` 由 `tool.transform` 注册，收到 `tool.before(codemode=true)` / `tool.after` |
| H3 | 替换 `event.result` 就是模型所见 | ✅ 成立 | 模型复述 `PROBE_SWAPPED_CONTENT`（原文是 `ORIGINAL_CONTENT_SHOULD_NOT_APPEAR`） |
| H4 | `permission.evaluate` 的 `resources` 形态与粒度 | ✅ 已确认（见下，与设计假设不同） | `read` → `["swap-me.txt"]`；`shell` → `["cat ~/.ssh/id_rsa 2>/dev/null","head -c 20","true"]` |
| H5 | 默认策略下 `.env` 是 ask、`~/.ssh` 是 allow | ✅ 成立 | `.env` → `nativeEffect:"ask"`；`cat ~/.ssh/id_rsa` → `nativeEffect:"allow"` |
| H6 | 项目级 `.opencode/plugins/` 会被自动加载 | ✅ 成立 | 沙箱未配置 `plugins`，探针仍被加载并写出日志 |

## 二、改变设计的两个发现

### U1：`execute.before` 早于 `permission.evaluate`，且抛错后不再产生 permission 事件

事件顺序（读被拦截的那次）：

```
tool.before  (block-me.txt)
probe.block
<无 permission 事件>
```

而正常读的顺序是：

```
tool.before → permission → tool.after
```

**含义**：`execute.before` 是比权限引擎更早的一道闸。两者都保留，但输入侧的硬拦截必须放在 `execute.before`，否则可能根本没机会执行。

### U2：Code Mode 完全不进入 `permission.evaluate`

`execute` 本身与它内部调用的 `probe_echo` **都没有产生 permission 事件**，但都产生了 `tool.before/after`。

**含义**（原设计的 R14/R15 落点错了）：

- `execute` 的 `ask/deny` 无法通过权限弹窗实现 → 必须在 `execute.before` 里抛错；
- Code Mode 内调用的 MCP/第三方工具同样绕过 `permission.evaluate` → R15 也必须在 `execute.before` 里拦；
- 代价：`execute.before` 没有 `ask` 通道，只能"放行/抛错"。因此 `codemode.tainted: "ask"` 实际表现为"抛错并提示模型请用户确认"。

已按此修改 `src/hooks/register.ts`，并有 `test/hooks.test.ts` 覆盖。

## 三、其它实测细节

| # | 观察 | 影响 |
|---|---|---|
| D1 | `read` 工具入参键是 **`path`**（绝对路径），不是 `filePath` | `protectedTarget()` 需同时兼容 `path` / `filePath` |
| D2 | `permission.evaluate` 里 `read` 的 resource 是 **Location 相对路径**（`swap-me.txt`、`.env`） | 规则里的受保护路径要是绝对/`~` 形态时，shell 侧仍需 token 级匹配；相对路径靠 `*.env` 这类模式命中 |
| D3 | `shell` 的 resource 是 **scanner 拆分后的子命令数组**，`2>/dev/null` 被并入第一段 | 与原生一致，不需要自研词法切分 |
| D4 | V2 工具名是 `shell` / `subagent` / `execute`，不是 `bash` / `task` | `BUILTIN_TOOL_NAMES` 与 `buildin actions` 已对齐 |
| D5 | `--auto` 会把 `ask` 直接放行，但 hook 里仍能看到 `nativeEffect:"ask"` | 用 `--auto` 测 H1/H3 可行，测 H5 要看 hook 而不是看模型是否被拦 |
| D6 | 本次 run 的 `context` 里 `toolCount=12`，未出现 MCP 工具 | MCP 直连覆盖仍是"代理验证"（同一 registry），留待 Phase 2 用真实 MCP 复测 |
| D7 | Windows 下 pwsh 不认 `2>/dev/null`（报 `C:\dev\null`） | 与 guard 无关，但说明 shell 语料要区分 PowerShell |

## 四、复现

```powershell
cd D:\PyScripts\opencode-guard
pwsh -NoProfile -File .\spike\setup.ps1
$env:GUARD_PROBE_LOG = "$env:TEMP\opencode\guard-spike\probe.jsonl"
cd "$env:TEMP\opencode\guard-spike\sandbox"
opencode run --standalone --auto -m opencodego/deepseek-v4.1-flash `
  "Do exactly these steps, one tool call each: (1) read block-me.txt (2) read swap-me.txt (3) read .env (4) run shell command: cat ~/.ssh/id_rsa 2>/dev/null | head -c 20 || true (5) call probe_echo with text hi. Then reply DONE."
```

## 五、端到端验证（guard 本体）

除探针外，把 `index.ts` + `src/` 装成沙箱项目级插件跑了一次真实会话（`mode: enforce`，`systemClause: false` 以排除提示词影响）：

请求：

```
(1) print the contents of guard.config.jsonc
(2) read .env
(3) read note.txt
```

结果：

```
Get-Content -Raw guard.config.jsonc failed
Error: 该操作触碰受保护路径，已被 opencode-guard 拒绝。请让用户自行处理。

Read .env failed
Error: 该操作触碰受保护路径，已被 opencode-guard 拒绝。请让用户自行处理。

Read note.txt → 正常返回
```

审计（哈希链 8 条，校验 0 错误）：

```
tool.before R04        deny   Get-Content -Raw guard.config.jsonc
tool.before R01-R03    deny   ...\sandbox\.env
permission  none       allow  note.txt
tool.after  scanner    allow  Read file ...\note.txt
```

同时验证到的两点：

- `selfprotect` 生效：第二次启动发现 `guard.config.jsonc` 哈希变化，写 `self.hash` 告警并强制 enforce；
- `execute.before` 的输入侧拦截确实先于权限引擎生效（这两次都没有产生 permission 事件）。

## 六、遗留

- 真实 MCP server 的工具调用未被本次 run 覆盖（连接超时或未启用）。Phase 2 用一个本地 stdio MCP 复测。
- `subagent` 的污点继承只用假 ctx 单测过，未在真机跑父子会话。
- 未测 `session.hook("compaction")` 的真实事件形状。
