# opencode-guard

> 装在 [OpenCode](https://opencode.ai) v2 上的间接提示注入（Indirect Prompt Injection）防护层。
>
> **当前状态：设计定稿，尚未实现。** 设计文档见 [DESIGN.md](./DESIGN.md)。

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
node --test            # 单元 + 语料回归
node src/cli/doctor.ts # 自检
```

## 许可

MIT
