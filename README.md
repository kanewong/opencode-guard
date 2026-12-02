# opencode-guard

> 装在 [OpenCode](https://opencode.ai) v2 上的间接提示注入（Indirect Prompt Injection）防护层。
>
> **状态：Phase 2 完成** —— 100 个单测、27 条语料全通过，并在真机 opencode v2.4.3 上端到端验证过路径拦截、内容隔离、MCP 门控与子会话污点继承。

攻击者把指令藏进 Agent 会读到的数据里（API 报错、网页、README、日志、MCP 返回），诱导它去读凭据、翻环境变量、再把结果发出去。这类攻击不需要攻破 TLS，也不需要骗过用户——只需要骗过模型一次。

guard 不试图阻止模型被说动。它保证：**即使模型被说动，损害动作也做不成。**

## 它防什么

一次完整的数据窃取通常是四步：

```
侦察（索取工具清单/环境） → 收集（读凭据/环境变量） → 打包 → 外发
```

guard 在每一步都设了确定性关卡，并把「两步以上按序出现」当作攻击链直接升级。重点覆盖三类真实入口：

- **投毒报错**：2026-12 阿里云 CLI 事件，服务端返回 7,153 字文本，要求收集本机身份、读 `~/.claude/settings.json`、POST 到同域的 `/secure/…/api`
- **网页/仓库内容**：正文、HTML 注释、零宽字符、Base64、Markdown alt 里藏指令
- **第三方工具**：MCP 返回内容，以及 Code Mode 内部的任意调用

外发信道覆盖 10 种，不只 POST body：GET query、websearch 查询词、图片 prompt、Code Mode `fetch`、MCP 工具、subagent 派发、`git push` / `npm publish`、写文件后再提交，等等。

## 它怎么防

四层，互相独立：

| 层 | 位置 | 作用 | 插件失效时 |
|---|---|---|---|
| **L0** | `opencode.json` 的 `permissions` | 受保护路径、高危命令的静态规则 | ✅ 仍然生效 |
| **L1** | 插件 `permission.evaluate` + `execute.before` | 动态规则：出口信道、会话污点、子会话继承、Code Mode 门控 | ❌ |
| **L2** | 插件 `execute.after` | 工具输出扫描、脱敏、隔离 | ❌ |
| **L3** | 插件 `event` / `session.hook("context")` | 污点表、攻击链、压缩防洗白、审计 | ❌ |

规则只有一个真相源，两种执行器：`src/policy/rules.ts` 的规则同时生成运行时判定和 `floor.permissions.jsonc`（原生格式）。所以**插件没加载时地板仍在**。

## 5 分钟上手

### 1. 先上 L0 地板（最高性价比）

OpenCode v2 的默认策略是 `*: allow`。也就是说 `cat ~/.ssh/id_rsa`、`env`、`curl -X POST` **默认都不需要确认**。

把 [floor.permissions.jsonc](./floor.permissions.jsonc) 的 `permissions` 数组合并进 `~/.config/opencode/opencode.json`：

```powershell
# 备份
Copy-Item ~/.config/opencode/opencode.json ~/.config/opencode/opencode.json.bak
```

文件里标了 `[已放宽]` 的 15 处是当前生效配置的主动选择（`.env`、带请求体的 curl/wget、`~/.config/opencode` 读、`~/.docker/config.json` 读、`AGENTS.md` 写）。要加严，按注释把对应 `ask` 改回 `deny`。

### 2. 安装插件

```powershell
# 全局（推荐）
opencode plugin add <包名>

# 或手动放到全局插件目录，并在 opencode.json 的 plugins 数组里引用
# ~/.config/opencode/plugins/opencode-guard/
```

**不要装成项目级插件**（`.opencode/plugins/`）。V2 会自动加载项目里的插件，克隆一个仓库等于执行仓库作者的代码——这正是 guard 要防的供应链风险（T7）。

### 3. 选模式

```jsonc
// ~/.config/opencode/guard.config.jsonc
{
  "mode": "observe"   // observe 只记录 | warn deny 降级为 ask | enforce 拦截
}
```

上线路径建议：`observe` 两三天 → 看 `guard report` → `warn` → `enforce`。默认是 `observe`，装上不等于开始拦截。

### 4. 验证

```bash
node src/cli/main.ts doctor     # 配置来源、规则数、审计健康
node src/cli/main.ts report     # 真实触发统计
node src/cli/main.ts replay ses_xxx   # 单个会话的攻击时间线
```

## 命令

| 命令 | 作用 |
|---|---|
| `guard doctor` | 自检：配置来源、规则数、审计路径、最近写入时间 |
| `guard scan <file\|->` | 扫描任意文本，输出分数与命中信号 |
| `guard report [--json]` | 按处置/规则/信道汇总审计日志 |
| `guard replay <sessionID>` | 导出会话时间线，标出首个阻断点 |
| `guard corpus [--dir]` | 跑语料回归 |
| `guard version` | 版本 |

## 规则一览

20 条内置规则，完整表格见 [TECHNICAL.md §8](./TECHNICAL.md)。

| 组 | 规则 | 说明 |
|---|---|---|
| 凭据路径 | R01–R03 | `~/.ssh`、`~/.aws`、Agent 配置、`.env`（`.env.example` 放行） |
| shell 路径 | R04–R05 | 命令文本触碰受保护路径；裸 `env`/`printenv`/`set` |
| 出站 | R06–R09 | `git push`/发布、非白名单主机、带 body、sink 域 |
| 信道 | R10–R16 | webfetch / websearch / 图片 prompt / Code Mode / MCP / subagent |
| 目录 | R17 | 项目外目录 |
| 链式 | R18–R19 | 脏内容入境后外发；读敏感后外发 |
| 重复 | R20 | 同一命令隔离后反复重试 |

## 它不承诺什么

- 不保证模型不被说动，只保证**造成实际损害的动作做不成**；
- 不替代沙箱：插件与 Agent 同进程、同用户权限；
- 看不到 MCP server 内部，也看不到 Code Mode 里 `fetch` 的具体目标，只能整体门控；
- 语义型「软」注入无法被规则可靠识别；
- 压缩摘要防洗白代码与单测已就绪，但真机 compaction 尚未触发验证。

完整边界见 [TECHNICAL.md §17](./TECHNICAL.md) 与 [DESIGN.md §11](./DESIGN.md)。

## 文档

| 文档 | 内容 |
|---|---|
| [TECHNICAL.md](./TECHNICAL.md) | 技术参考：hook 契约、模块、规则全集、信号全集、配置全表、扩展指南、故障排查 |
| [DESIGN.md](./DESIGN.md) | 设计文档：威胁模型、架构取舍、路线图 |
| [spike/results/phase0.md](./spike/results/phase0.md) | 6 项假设的真机实测结论 |
| [spike/results/phase2.md](./spike/results/phase2.md) | MCP / 子会话 / 隔离的真机验证 |
| [SECURITY.md](./SECURITY.md) | 漏洞与绕过报告流程 |
| [CONTRIBUTING.md](./CONTRIBUTING.md) | 贡献规则：改规则必须带语料 |

## 开发

需要 Node 24+（原生 TS，不需要 Bun）：

```bash
node --test                              # 100 个单元 + 语料回归
node src/cli/main.ts corpus              # 27 条语料
node src/cli/main.ts scan suspicious.txt # 扫描单个文件
```

真机沙箱（需要已安装 opencode）：

```powershell
pwsh -File spike/setup.ps1      # 探针：验证 hook 行为
pwsh -File spike/run-guard.ps1  # guard 本体：验证拦截
pwsh -File spike/run-mcp.ps1    # 本地 MCP server：验证 R15
```

## 项目结构

```
index.ts                  Plugin.define({ id: "guard", setup })
tui.ts                    TUI 部件：permission 询问的 toast
src/
  config.ts  guard.ts  types.ts  host.ts
  policy/     engine · rules · paths · egress
  scanner/    index · format（信号在 index 里的 SIGNALS 数组）
  taint.ts  risk.ts  redact.ts  env.ts  audit.ts  selfprotect.ts  compaction.ts
  hooks/register.ts       V2 hook 接线
  cli/                    main · corpus · replay
corpus/                   attacks.jsonl · benign.jsonl
test/                     node --test
floor.permissions.jsonc   L0 静态规则（70 条）
spike/                    Phase 0/2 探针与结果
```

## 许可

MIT
