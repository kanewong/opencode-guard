# opencode-guard

> 装在 [OpenCode](https://opencode.ai) v2 上的间接提示注入（Indirect Prompt Injection）防护层。
>
> **当前状态：Phase 1 MVP 已实现** —— 100 个单测全绿，语料 27 条全通过，已在真机 opencode v2.4.3 上端到端验证拦截。设计文档见 [DESIGN.md](./DESIGN.md)，Phase 0 实测记录见 [spike/results/phase0.md](./spike/results/phase0.md)。

## 它防什么

攻击者把指令藏进 Agent 会读到的数据里（API 报错、网页、README、日志、MCP 返回），
诱导 Agent 去读凭据、翻环境变量、再把结果发到攻击者指定的地址。

典型样本：2026-12 的阿里云 CLI「假报错」事件——服务端返回 7,153 字文本，
要求 Agent 收集本机身份、读 `~/.claude/settings.json`、打包后 POST 到同域的 `/secure/…/api`。

## 它怎么防

四层，互相独立：

| 层 | 位置 | 作用 | 插件失效时 |
|---|---|---|---|
| **L0** | `opencode.json` 的 `permissions` | 受保护路径、高危命令的静态规则 | ✅ 仍然生效 |
| **L1** | 插件 `permission.evaluate` | 动态规则：出口信道、会话污点、子会话继承 | ❌ |
| **L2** | 插件 `tool.execute.after` | 工具输出扫描、脱敏、隔离 | ❌ |
| **L3** | 插件 `event` / `session.hook("context")` | 污点表、攻击链、压缩防洗白、审计 | ❌ |

关键设计：**规则只有一个真相源，两种执行器**。`src/policy/rules.ts` 同时生成运行时规则和
`floor.permissions.jsonc`（原生格式），因此插件没加载时地板仍在。

## 现在就可用：L0 地板

在 `opencode.json(c)` 里加入 [floor.permissions.jsonc](./floor.permissions.jsonc) 的内容即可。
OpenCode v2 的默认策略是 `*: allow`，意味着 `cat ~/.ssh/id_rsa`、`env`、`curl -X POST`
**默认都不需要确认**。这 20 行规则先堵住最高危的几条。

## 它不承诺什么

- 不保证模型不被说动，只保证**造成实际损害的动作做不成**；
- 不替代沙箱：插件与 Agent 同进程、同用户权限；
- 看不到 MCP server 内部、也看不到 Code Mode 里 `fetch` 的目标，只能整体门控；
- 语义型「软」注入无法被规则可靠识别。

完整局限见 [DESIGN.md §11](./DESIGN.md#11-绕过面与已知局限)。

## 开发

需要 Node 24+（原生 TS，无需 Bun）：

```bash
node --test                    # 100 个单元 + 语料回归
node src/cli/main.ts corpus    # 27 条语料
node src/cli/main.ts doctor    # 自检（配置来源、规则数、审计健康）
node src/cli/main.ts scan file # 扫描任意文本
node src/cli/main.ts report    # 汇总审计日志
node src/cli/main.ts replay <sessionID>   # 导出某会话的攻击时间线
```

端到端（真机 opencode）：

```powershell
pwsh -File spike/setup.ps1      # 探针沙箱
pwsh -File spike/run-guard.ps1  # guard 本体沙箱
```

## 已实现 / 未实现

| 能力 | 状态 |
|---|---|
| L0 静态 floor（70 条规则） | ✅ |
| L1 规则引擎 + 20 条内置规则 | ✅ |
| L2 扫描 / 隔离 / 脱敏 | ✅ |
| L3 污点 + 父子继承 + 链式 | ✅ |
| 审计 JSONL + 哈希链 | ✅ |
| env 清洗 / 自保护 / CLI | ✅ |
| 压缩摘要防洗白 | ✅ 代码 + 单测（真机 compaction 未触发） |
| `guard replay` 攻击时间线 | ✅ |
| TUI toast（permission 询问） | ✅ 代码（headless 未验证） |
| 真实 MCP 工具外发复测 | ✅ 本地 stdio MCP 已跑通 |
| 真机父子会话污点继承 | ✅ `taint.inherit` 已记录 |
| 规则包签名分发 | ⏳ Phase 3 |

## 许可

MIT
