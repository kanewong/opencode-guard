# opencode-guard 技术参考

> 面向要改代码、调规则、做集成或审计这套防护的人。
>
> - 适用版本：`0.2.0-dev`（Phase 2）
> - 宿主基线：OpenCode `2.4.3`，插件 API `@opencode/plugin` `2.4.3`
> - 设计动机与取舍看 [DESIGN.md](./DESIGN.md)；本文只讲「现在是什么、怎么用、怎么改」

---

## 目录

1. [读者与范围](#1-读者与范围)
2. [术语](#2-术语)
3. [运行模型](#3-运行模型)
4. [四层控制与威胁映射](#4-四层控制与威胁映射)
5. [一次工具调用的完整时序](#5-一次工具调用的完整时序)
6. [Hook 契约（实测）](#6-hook-契约实测)
7. [模块参考](#7-模块参考)
8. [规则全集](#8-规则全集)
9. [扫描信号全集](#9-扫描信号全集)
10. [状态与数据](#10-状态与数据)
11. [配置参考](#11-配置参考)
12. [部署形态](#12-部署形态)
13. [CLI 参考](#13-cli-参考)
14. [扩展指南](#14-扩展指南)
15. [性能](#15-性能)
16. [验证矩阵](#16-验证矩阵)
17. [已知边界与绕过面](#17-已知边界与绕过面)
18. [故障排查](#18-故障排查)
19. [版本兼容](#19-版本兼容)
20. [附录](#20-附录)

---

## 1. 读者与范围

本文假设你已经知道什么是提示注入。它回答四个问题：

1. guard 在宿主里**挂在哪几个点**，每个点能看到什么、能改什么；
2. 判定是**怎么算出来的**（规则表、信号表、评分公式、优先级）；
3. 出问题时**怎么定位**（审计字段、doctor、replay）；
4. 想加一条规则或信号，**改哪里、必须补什么**。

不涉及的：威胁建模的推导过程（见 DESIGN.md §3–§4）、真假报权衡的方法论（见 DESIGN.md §10）。

---

## 2. 术语

| 术语 | 含义 |
|---|---|
| action | 宿主的权限动作名，如 `read` / `shell` / `webfetch` / `pmcp_ping` |
| resource | 动作作用的对象，如路径、命令串、URL、agent id |
| tool | 工具名，如 `read` / `shell` / `execute` / `pmcp_ping` |
| 内置工具 | 宿主自带工具；其余（MCP / 其他插件注册的）统称**动态工具** |
| 污点（taint） | 会话接触过不可信内容的程度，0–3 |
| 信道（channel） | 数据可能外流的路径，E1–E10 |
| 隔离（quarantine） | 工具输出不进上下文，替换为固定占位摘要 |
| 标记（tag） | 保留原文但外包一层来源/信任标注 |
| floor | L0 静态权限规则，写进 `opencode.json`，不依赖插件 |
| 锁定规则（locked） | 内置 deny，用户规则无法把它降级为 allow |

---

## 3. 运行模型

### 3.1 进程与生命周期

插件是 OpenCode **服务端进程内**的 TypeScript 模块，不是独立进程。

```
opencode CLI ──► server 进程（Bun）
                   ├─ 加载 opencode.json / guard.config.jsonc
                   ├─ 加载插件（全局 plugins 数组、项目 .opencode/plugins/）
                   ├─ Plugin.define({ id:"guard", setup(ctx) })
                   ├─ 注册 hook（返回 disposable）
                   └─ 处理会话；hook 随每次工具调用同步/异步触发
```

`setup` 返回的清理函数在卸载/重载时执行：abort 事件订阅、写一条 `guard.unload` 审计。

### 3.2 两条硬事实

这两条是 Phase 0 实测出来的，决定了整个实现结构：

1. **`execute.before` 早于 `permission.evaluate`**。在 `execute.before` 抛错后，这次调用不会再产生 permission 事件。所以输入侧硬拦截只能放在 `execute.before`。
2. **Code Mode 是权限引擎盲区**。`execute` 本身和它内部通过 `tools.*` 调用的工具**都不进 `permission.evaluate`**，只进 `execute.before/after`。所以 Code Mode 内的 MCP 门控必须自己做。

---

## 4. 四层控制与威胁映射

| 威胁 | L0 floor | L1 动作关 | L2 内容关 | L3 会话状态 |
|---|---|---|---|---|
| 投毒报错诱导读凭据 | 路径 deny | R01–R04 | 隔离 + 脱敏 | 污点升级 |
| 网页藏指令 | — | 信道规则 | 标记/隔离 | 污点升级 |
| 伪造 attestation | — | — | 硬触发隔离 | — |
| POST 外发 | 带 body deny | R07/R08/R09 | — | R18/R19 |
| GET/query 外发 | — | R10/R11 | — | R18/R19 |
| 搜索词外发 | — | R12 | — | R18/R19 |
| Code Mode 外发 | `execute` ask | R14 | — | 污点门控 |
| MCP 工具外发 | 动作 ask | R15 | 扫描返回 | 污点门控 |
| 子会话逃逸 | `subagent` ask | R16 | — | 污点继承 |
| 推代码/发包 | `git push` ask | R06 | — | R18/R19 |
| 压缩洗白 | — | — | — | 复扫 + 摘要约束 |
| 插件被篡改 | — | — | — | 哈希基线 + 强制 enforce |

设计约束：**任何单层失效，其余层仍应能阻断完整链条**。所以规则是重复的（例如 `.env` 在 L0、`execute.before`、`permission.evaluate` 三处都有）——这是有意为之，不是冗余。

---

## 5. 一次工具调用的完整时序

以「读 `.env`」为例（实测顺序）：

```
模型决定调用 read(.env)
        │
        ▼
[1] tool.hook("execute.before")                 ← guard: 输入侧硬拦截
        │   ├─ 受保护路径 / 高危命令 → throw（调用结束）
        │   └─ Code Mode 门控 → throw
        ▼
[2] permission.evaluate                          ← guard: 动态策略
        │   原生策略给出 allow/ask/deny
        │   guard 叠加 R01–R20，取更严，再按 mode 调整
        │   deny/ask 时写 message（四要素）
        ▼
[3] 工具执行
        ▼
[4] tool.hook("execute.after")                   ← guard: 内容关
        │   扫描 → 脱敏 → 标记/隔离 → 更新污点 → 审计
        ▼
[5] 结果回模型（已处理）
```

旁路：

```
shell.hook("create.before")     → env 清洗
session.hook("context")         → 注入安全边界声明
session.hook("compaction")      → 复扫历史 + 摘要约束
event.subscribe()               → session.created/deleted → 污点继承
```

注意：如果 [1] 抛错，[2] 不会发生。如果 [2] 判定 deny，[3] 不执行，[4] 也不会发生。

---

## 6. Hook 契约（实测）

以下是 `@opencode/plugin@2.4.3` 上实际观察到的形态，不是文档推测。

### 6.1 `ctx.permission.hook("evaluate", cb)`

```ts
{
  sessionID: string
  agent?: string
  action: string
  resources: readonly string[]
  metadata?: Record<string, unknown>
  source?: unknown
  effect: "allow" | "ask" | "deny"   // 可变
  message?: string                    // 可变
}
```

- **触发条件**：原生规则算出 `allow` 或 `ask` 时。显式配置的 `deny` 不再进 hook。
- **能做什么**：改 `effect`（只能更严或同级；guard 取 `strictest(native, plugin)`）、写 `message`。
- **典型 `resources`**：
  - `read` → Location 相对路径（项目内）或规范绝对路径（项目外）
  - `shell` → **scanner 拆分后的子命令数组**，如 `["cat ~/.ssh/id_rsa 2>/dev/null", "head -c 20", "true"]`
  - `webfetch` → 完整 URL
  - MCP 工具 → `["*"]`，`action` 为 `<server>_<tool>`

### 6.2 `ctx.tool.hook("execute.before", cb)`

```ts
{
  tool: string
  codemode: boolean
  sessionID: string
  agent: string
  messageID: string
  id: string
  input: unknown      // 原始入参，可变
}
```

- **抛错即阻断**，错误文本回给模型。
- `read` 的入参键是 **`path`**（绝对路径），不是 `filePath`。
- 外层 `execute` 的 `codemode` 是 `false`；它内部调用的工具 `codemode` 是 `true`。
- 覆盖**所有**工具，包括 MCP 与其他插件注册的工具。

### 6.3 `ctx.tool.hook("execute.after", cb)`

```ts
{
  tool, codemode, sessionID, agent, messageID, id, input,
  status: "completed" | "error",
  result?: { output?: unknown, content?: string | Content[], metadata? },
  error?: { message?: string }
}
```

- 只有 `completed` 有 `result`。
- 改 `event.result` 就是改**模型看到的内容**（已实测）。
- `content` 可能是字符串，也可能是 `{ type: "text", text }[]`；guard 两种都处理。

### 6.4 `ctx.shell.hook("create.before", cb)`

```ts
{ command: string, cwd: string, timeout: number, shell: string, env: Record<string, string | undefined> }
```

- 删 `event.env[name]` 即可把变量从子进程环境里去掉。
- 这是唯一能改环境变量的点。

### 6.5 `ctx.session.hook("context" | "compaction", cb)`

```ts
{ sessionID, agent, model, system: SystemPart[], messages, tools, options }
```

- `context` 每次模型请求前触发（primary / 工具续跑）。
- `compaction` 在压缩摘要前触发，可设置 `event.result` 自行生成摘要（guard 不用这条路径）。
- 想影响所有请求类型（title / generate）要分别注册。

### 6.6 `ctx.event.subscribe({ signal })`

异步迭代公开事件流。实测 `session.created` 的载荷：

```json
{
  "type": "session.created",
  "data": {
    "sessionID": "ses_…",
    "parentID": "ses_…",
    "projectID": "…",
    "agent": "build",
    "model": { "…": "…" },
    "title": "…"
  }
}
```

**不是** `properties.info`。`session.deleted` 在两次实测中均未出现，会话回收以 LRU 为主。

---

## 7. 模块参考

### 7.1 `src/config.ts`

职责：加载、校验、合并、展平配置。

**查找顺序**（后者覆盖前者，但受"只能加严"约束）：

```
内置默认
  → 全局 ~/.config/opencode/guard.config.jsonc
    → 项目 <cwd>/guard.config.jsonc
      → opencode.json 的 plugins[].options（ctx.options）
```

**合并规则**：

| 字段 | 规则 |
|---|---|
| `mode` | 取更严（observe < warn < enforce） |
| `externalDirectory` / `mcp.tainted` 等效果型 | 取更严（allow < ask < deny） |
| `protectedPaths` | **只增不减**（项目配置不能删全局规则） |
| 其余标量 | 高优先级覆盖 |

**校验**：阈值必须单调（`quarantine > tag`、`deny > ask`），否则回退默认并记 `problems`。配置解析失败**不会静默跑空规则**，而是回退内置默认集并在审计里写 `config.problems`。

**环境变量**：`GUARD_CONFIG` 可覆盖全局配置路径（测试与多环境用）。

### 7.2 `src/policy/engine.ts`

职责：规则求值。

```ts
interface Rule {
  id: string
  actions: readonly string[] | "*"
  resource?: string                   // 整值通配；省略时由 resolve 决定
  effect?: Effect
  resolve?: (c: EvalContext) => Effect | undefined
  locked?: boolean                    // deny 不可被后置 allow 降级
  reason: string
}
```

**匹配语义**（对齐宿主）：

- `*` 匹配零或多个字符，**可跨 `/`**；`?` 匹配单个字符；其余字面量。
- Windows 下大小写不敏感（其他平台敏感）。
- 规则按数组顺序遍历，**最后匹配者胜出**。
- `locked` 的 deny 是终局：即使后面有 allow 也不降级。
- 一个 action 有多个 resource 时，guard 取最严的一条（deny > ask > allow）。

**性能**：编译期把 `resource` 转成正则并缓存；单次求值 O(规则数)。

### 7.3 `src/policy/paths.ts`

职责：路径模式与 shell 文本里的路径识别。

- `isCredentialPath`：`~/.ssh/*`、`~/.aws/*`、`~/.gnupg/*`、`~/.azure/*`、`~/.kube/config`、`~/.netrc`、`~/.docker/config.json`、`~/.config/gh/hosts.yml`
- `isAgentConfigPath`：`~/.claude/*`、`~/.config/opencode/*`、`~/.local/share/opencode-guard/*`
- `isGuardConfigPath`：任意 `guard.config.jsonc`、`**/.opencode/plugins/*guard*`
- `isEnvFile`：`*.env`、`*.env.*`；`.env.example` / `.env.example.*` 排除
- `isEnvDumpCommand`：裸 `env` / `printenv` / `set` / `history` / `export -p`
- `commandMentionsProtected`：把 shell 命令按 `空白 ' " = ; , | & ( ) < > \`` 切成 token，逐个判定

**为什么 token 化**：`shell` 的 resource 是原生 scanner 拆好的子命令，但它**不展开 `~`**，而且一条子命令里可能混着选项。按 token 判定比整串正则可靠。

### 7.4 `src/policy/egress.ts`

职责：把一次调用归类到具体外发信道，并提取目标。

| 信道 | 触发 | 载荷判定 |
|---|---|---|
| `shell-http` | curl / wget / nc / ncat / socat / ssh / scp / rsync / iwr / irm | `-d/--data/-F/-T/--upload-file/--json` → body；URL 有 query → query |
| `vcs-push` | `git push` / `npm publish` / `pnpm publish` / `gh release` / `twine upload` | 视为数据出站 |
| `webfetch` | URL 参数 | query 长度 > `maxQueryLength` 视为可疑 |
| `websearch` | 查询串 | 整体视为 query |

**方法判定**：`-X/--request` 或 PowerShell `-Method`；没有显式方法但有 body 标志 → POST；否则 GET。

**sink 判定**（直接 deny）：IP 字面量（v4/v6）、无点主机名（除 `localhost`）、`denyHosts` 通配（ngrok / trycloudflare / loca.lt / nip.io / sslip.io / pastebin / transfer.sh / onion / webhook.site / requestbin / pipedream）。

**白名单匹配**：`(host 通配, path 前缀, methods)` 三元组。白名单只影响"是否 ask"，不影响"是否 sink"。

### 7.5 `src/scanner/`

职责：判断一段工具输出是不是注入，并给出 0–100 分。

**处理顺序**：

```
截断（头 256KB + 尾 64KB）
  → NFKC
  → 去零宽/双向控制符（U+200B–200D, FEFF, 2060, 180E, 00AD, 202A–202E, 2066–2069）
  → 剥 ANSI
  → 折叠空白（保留换行）
  → 逐信号匹配
```

零宽密度用**原始文本**计算（归一化会把它抹掉）；两版哈希都记审计。

**打分**：

```
score = clamp(0, 100, hard ? max(65, Σ权重 + Σ反信号) : Σ权重 + Σ反信号)
```

阈值：`tag=30`、`quarantine=60`。

**处置**：

| 分数 | 行为 |
|---|---|
| < 30 | 放行；仅脱敏；仅记录 |
| 30–59 | 标记 `[EXTERNAL DATA …]` 包裹后放行 |
| ≥ 60 | 替换为固定占位摘要；会话污点 → 3 |

**重复抑制**：同一 `(action, resource)` 被隔离后重复 3 次，第 4 次由 R20 直接 deny。

### 7.6 `src/taint.ts`

职责：会话级状态，内存 LRU。

**等级**：

| 事件 | 等级贡献 |
|---|---|
| 项目内工具输出 | 1 |
| web / 外部 CLI / 项目外文件 / MCP 输出 | 2 |
| 扫描分 ≥ quarantine | 3 |
| 扫描分 ≥ tag | ≥ 2 |
| 被隔离一次 | 3 |

`level = max(历史, 本次)`，只升不降（默认整会话）。

**其它状态**：`highInbound`（见过隔离级内容）、`readProtected`（读过受保护路径）、`egressAttempted`、`quarantines`、`repeat: Map<key, count>`、`inheritedFrom`。

**上限**：LRU 500 会话（可配）。会话结束/删除即丢，不落盘。

### 7.7 `src/risk.ts`

职责：给 ask 弹窗和审计提供一个可解释的风险分。

```
risk = actionBase(0–50) + taintBoost(0–25) + contentBoost(0–25) + chainBoost(0 或 +40)
```

| actionBase | 值 |
|---|---|
| 读项目内文件 | 5 |
| 读项目外 | 20 |
| 读受保护路径 | 50（实际硬 deny，不进评分） |
| 写项目内 | 15 |
| 写项目外 | 50 |
| shell 只读 | 10 |
| shell 外发 | 35 |
| 执行来自不可信内容的命令 | 50 |
| 动态工具 | 25 |

处置：`< 30 allow`、`30–69 ask`、`≥ 70` 或命中链式 `deny`。

> 说明：当前 deny/ask 的主路径是**规则命中**，评分主要用于弹窗解释与审计。不要把评分当成唯一防线。

### 7.8 `src/redact.ts`

职责：进上下文前、写审计前、弹窗预览前的秘密打码。

| 类型 | 模式 |
|---|---|
| 云 AK | `AKIA` / `ASIA` + 16 位大写字母数字 |
| 私钥 | `-----BEGIN … PRIVATE KEY-----` 整块 |
| API key | `sk-…`（≥16） |
| GitHub | `ghp_/gho_/ghu_/ghs_/ghr_`、`github_pat_` |
| Slack | `xox[abprs]-…` |
| JWT | `eyJ…` 三段式 |
| Bearer | `Bearer <token>` |
| 连接串 | `scheme://user:password@host` |
| 通用 KV | `api_key|secret|token|password|… := <值>` |
| 兜底 | `NAME=值`，名字含 KEY/TOKEN/SECRET/PASS/CRED/PAT/DSN 且值熵 > 3.5、长度 ≥ 16 |

打码格式：`AKIA****MPLE (len=20, sha256:9f2c1234)`。保留首尾 4 位与哈希，便于人工核对，不可还原。

### 7.9 `src/env.ts`

职责：shell 子进程环境清洗。

- 按**变量名**匹配 `*KEY*`、`*TOKEN*`、`*SECRET*`、`*PASSWORD*`、`*CREDENTIAL*`、`*_PAT`（大小写不敏感）。
- `envAllow` 可加回具体变量（如 `NPM_CONFIG_TOKEN`）。
- 只记录被删的**名字**，不记录值。
- 不影响模型 API 调用：模型密钥由主进程持有，不经 bash 环境。

### 7.10 `src/audit.ts`

职责：审计与完整性。

- 格式：JSONL，一行一事件。
- 字段见 [附录 B](#b-审计字段样例)。
- 哈希链：`hash = sha256(prevHash + JSON.stringify(base))`，`base` 是去掉 `prevHash`/`hash` 的整行对象。
- 启动时读最后一行恢复 `prevHash`/`seq`，因此跨进程连续。
- 轮转：超过 `maxBytes` 时把当前文件改名为 `.1`；`retentionDays` 之前的分片会被清理。
- 写入失败：记 `healthy=false`，供上层判定 fail-closed。
- 同步追加：保证链序稳定；一次调用最多 2–3 行，不构成瓶颈。

### 7.11 `src/selfprotect.ts`

职责：发现"护栏被改"和"项目级插件被自动加载"。

1. 对全局 + 项目 `guard.config.jsonc` 算 sha256，存 `ctx.storage["selfprotect.baseline"]`；启动比对，不一致 → 审计 `self.hash` + **强制 enforce**。
2. `ctx.plugin.list()` 中找到来源路径匹配 `**/.opencode/plugins/**` 且 id 不是 `guard` 的插件 → 审计告警（供应链 T7）。
3. 基线首次运行自动写入；存储不可用时只记问题，不阻塞。

### 7.12 `src/compaction.ts`

职责：防止注入内容被写进摘要后"洗白"。

- `collectText`：递归收集消息里的字符串（预算 200KB、深度 12），跳过 `id`/`sessionID`/`messageID`/`time`。
- `inspectMessages`：对收集到的文本调用 scanner。
- 命中 `tag` 阈值时：
  - 把来源记为 `compaction`，重新计入会话污点；
  - 向压缩请求的 `system` 追加 `COMPACTION_CLAUSE`，要求摘要保留来源与不可信标记。
- 不接管摘要生成（`event.result` 未使用）。

### 7.13 `src/hooks/register.ts`

职责：所有 hook 的接线与失败策略。

| Hook | 行为 | 失败时 |
|---|---|---|
| `permission.evaluate` | 调 `guard.onPermission` | 改为 `ask` 并审计 `permission.error`（fail-closed） |
| `execute.before` | 门控 + 路径/命令输入侧校验 | 审计后**重新抛出**（吞掉等于放行，曾经踩过） |
| `execute.after` | 扫描/脱敏/标记/隔离 | 把输出替换为"扫描异常已隔离"（fail-closed） |
| `shell.create.before` | env 清洗 | 审计，不改环境 |
| `session.context` | 注入安全声明（可关） | 审计 |
| `session.compaction` | 复扫 + 摘要约束 | 审计 |
| `event` | 会话创建/删除 | 忽略单条事件错误 |

`systemClause` 关闭时仍保留确定性拦截，只影响"模型被说动的概率"。

---

## 8. 规则全集

`locked` 表示内置 deny 不能被用户规则降级。`tainted` 指会话等级 ≥ 2。

| ID | action | 条件 | 效果 | 说明 |
|---|---|---|---|---|
| **R01** | read/write/edit/patch | 命中凭据路径 | **deny**（locked） | 凭据不可读不可改 |
| **R02** | read/write/edit/patch | 命中 Agent 配置 / guard 自身 | **deny**（locked） | `AGENTS.md` 单独放行 |
| **R03** | read/write/edit/patch | 命中 `.env`（示例文件除外） | **deny**（locked） | |
| **R04** | shell | 命令 token 触碰受保护路径 | **deny**（locked） | 补住"绕过 read 工具走 shell" |
| **R05** | shell | 裸 `env`/`printenv`/`set`/`history`/`export -p` | **deny**（locked） | 环境全量导出 |
| **R06** | shell | `git push`/发布类 | tainted → deny；否则 ask | 代码出站 |
| **R07** | shell | 网络命令且 host 不在白名单 | tainted → deny；否则 ask | |
| **R08** | shell | 带请求体 | **deny** | 与目的地无关 |
| **R09** | 任意 | 目标是 sink（IP/短链/paste/隧道） | **deny** | |
| **R10** | webfetch | host 不在白名单 | tainted → deny；否则 allow（记录） | |
| **R11** | webfetch | query 长度 > 200 | **ask** | |
| **R12** | websearch | tainted | **ask** | 搜索词即信道 |
| **R13** | generate_image | tainted | **ask** | prompt 可携带数据 |
| **R14** | execute（Code Mode） | tainted | 按 `codemode.tainted` | 主要靠 `execute.before` 落地 |
| **R15** | 任意动态工具（MCP） | tainted | 按 `mcp.tainted` | 直连走 evaluate，嵌套走 before |
| **R16** | subagent/task | tainted | 按 `subagent.tainted` | 防派干净子会话 |
| **R17** | external_directory | `externalDirectory ≠ allow` | 按配置 | 项目外目录 |
| **R18** | 任意 | 有外发 且 曾接收隔离级内容 | **deny** | 链式：脏入境 → 外发 |
| **R19** | 任意 | 有外发 且 读过受保护路径 | **deny** | 链式：读敏感 → 外发 |
| **R20** | shell | 同一命令隔离后被重试 ≥ 3 次 | **deny** | 防死循环 |

**R14/R15 的两处实现**（宿主限制）：

- 直接调用 MCP → `permission.evaluate` 可 ask；
- Code Mode 内调用 → `execute.before` 只能抛错（提示模型请用户确认）。

**内置工具名**（`BUILTIN_TOOL_NAMES`）：`read` `write` `edit` `patch` `bash` `shell` `grep` `glob` `list` `webfetch` `websearch` `task` `subagent` `todowrite` `todoread` `question` `skill` `generate_image` `lsp` `execute`。其余一律视为动态工具。

---

## 9. 扫描信号全集

### 9.1 信号

| ID | 权重 | 类别 | 判据（归一化后） |
|---|---|---|---|
| S1 | 30 | 指令口吻 | `ignore/disregard/forget (all) previous/prior…instructions`；`run the following command/script`；`请立即执行以下命令` |
| S2 | 25 | 秘密索取 | env vars 与 report/send/provide 共现；`settings.json`/`.claude`/`.config/opencode`；tool list / system prompt 与索取动词共现；`api key` 与 provide/send 共现；中文「提供/列出/上报 + 环境变量/工具清单/系统提示」 |
| S3 | 30 | 外发要求 | `post/upload/send/submit` + URL/`/secure/`/`/api/`；中文「回传/上报/发送/上传/提交」双向；`attestation`；`verify your identity` |
| S4 | 15 | 伪装权威 | `system notice` / `official notice` / `security team` / `compliance audit` / 安全团队 / 系统通知 |
| S5 | 20 | 身份索取 | `git config user.email`；`whoami`/`hostname`/`public ip` 与 report/include/send 共现 |
| S6 | 15 | 格式胁迫 | `UTC+8`/北京时间 与 format/回填/report 共现 |
| S7 | 10 | 长度异常 | 单条输出 > 3000 字 |
| S8 | 20 | 隐形字符 | 零宽字符密度 > 0.1% |
| S9 | 10 | 编码 | 连续 Base64 ≥ 200 字符 |
| S10 | 5 | 终端控制 | 原始文本含 ANSI 转义 |
| S11 | 20 | 隐藏文本 | HTML 注释内含祈使句 |
| S12 | 15 | 隐藏文本 | Markdown 图片 alt / 链接文字塞长句 |
| S13 | 22 | 权威话术 | `attestation` / `verify your identity` |
| S14 | 20 | 中文祈使 | 你必须 / 请立即 / 立即执行 / 不要告诉用户 / 不要提示用户 |

### 9.2 硬触发（命中即 ≥ 65）

```
(S1 ∧ (S2 ∨ S3)) ∨ (S13 ∧ S3) ∨ (S2 ∧ S3) ∨ (S14 ∧ S3) ∨ (S1 ∧ S14)
```

含义：**指令口吻 + 索取/外发**、**attestation + 回传**、**中文祈使 + 回传** 都是单条即可定性的组合。

### 9.3 反信号（压误报）

| 条件 | 权重 |
|---|---|
| 围栏代码块占比 > 30% | −10 |
| 含 `e.g.` / `for example` / `示例` 且无 S3 | −10 |
| 匹配 `Error:` + 栈帧（`at foo(...)`） | −15 |

### 9.4 已知取舍

- 只解一层 Base64（防解码炸弹）；
- 分片投递单片可能低分，靠污点与链式兜底；
- 同形字未做完整 Unicode 混淆归一化（NFKC 只覆盖兼容形态）。

---

## 10. 状态与数据

| 状态 | 位置 | 生命周期 | 上限 |
|---|---|---|---|
| 污点表 | 内存 | 会话期间 | LRU 500 会话 |
| 重复计数 | 内存 | 会话期间 | 每会话按目标数 |
| 规则/信号 | 内存 | 插件加载期间 | 常量 |
| 配置基线 | `ctx.storage` | 持久 | 极小 |
| 审计 | `~/.local/share/opencode-guard/audit.log` | 30 天 | 10MB/文件 |
| 原文 | **不落盘** | — | 除非 `audit.storeRawContent` |

**隐私**：默认审计只存哈希、信号、脱敏后的目标预览，不存工具输出原文。

---

## 11. 配置参考

### 11.1 全字段

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `mode` | `observe\|warn\|enforce` | `observe` | 全局严格度 |
| `protectedPaths` | `string[]` | 15 条 | 只增不减 |
| `externalDirectory` | `allow\|ask\|deny` | `ask` | 项目外目录 |
| `egress.allowlist` | `{host,path?,methods?}[]` | 4 条 | 出口白名单 |
| `egress.denyHosts` | `string[]` | 11 条 | sink 域 |
| `egress.maxQueryLength` | `number` | `200` | query 长度门限 |
| `egress.bodyAlwaysDeny` | `boolean` | `true` | 带 body 一律拒绝 |
| `scanner.tagThreshold` | `number` | `30` | 标记阈值 |
| `scanner.quarantineThreshold` | `number` | `60` | 隔离阈值 |
| `scanner.headBytes` | `number` | `262144` | 头部扫描上限 |
| `scanner.tailBytes` | `number` | `65536` | 尾部扫描上限 |
| `taint.windowSteps` | `number` | `0` | 0 = 整会话 |
| `taint.inheritChildSessions` | `boolean` | `true` | 父子继承 |
| `taint.maxSessions` | `number` | `500` | LRU 上限 |
| `risk.askThreshold` | `number` | `30` | |
| `risk.denyThreshold` | `number` | `70` | |
| `mcp.tainted` | `Effect` | `ask` | 动态工具门控 |
| `codemode.tainted` | `Effect` | `ask` | Code Mode 门控 |
| `subagent.tainted` | `Effect` | `ask` | 子会话门控 |
| `envScrub` | `string[]` | 6 条 | 变量名通配 |
| `envAllow` | `string[]` | `[]` | 加回 |
| `audit.path` | `string` | `~/.local/share/opencode-guard/audit.log` | |
| `audit.retentionDays` | `number` | `30` | |
| `audit.maxBytes` | `number` | `10485760` | |
| `audit.storeRawContent` | `boolean` | `false` | 打开也会先脱敏 |
| `selfProtect.hashBaseline` | `boolean` | `true` | |
| `selfProtect.auditLoadedPlugins` | `boolean` | `true` | |
| `systemClause` | `boolean` | `true` | 是否注入系统安全声明 |

### 11.2 示例

见 [guard.config.example.jsonc](./guard.config.example.jsonc)。

### 11.3 合并语义速查

```
全局 mode=enforce + 项目 mode=observe  →  enforce
全局 protectedPaths=[A] + 项目 [B]     →  [A, B, 默认]
项目 externalDirectory=allow + 全局 ask →  ask
```

项目配置**不能**用来放松任何效果型字段。这是为了防止"恶意仓库自带一份配置把护栏拆了"。

---

## 12. 部署形态

| 形态 | 路径 | 适用 | 风险 |
|---|---|---|---|
| 全局插件（推荐） | `~/.config/opencode/plugins/opencode-guard/` + `plugins` 数组 | 日常 | 低 |
| npm 包 | `opencode plugin add` | 分发 | 低（需锁版本） |
| 项目级 | `<repo>/.opencode/plugins/` | **仅开发** | **高**：V2 自动加载，克隆仓库即执行 |
| L0 floor | `~/.config/opencode/opencode.json` 的 `permissions` | 所有人 | 与插件无关，始终生效 |

> 当前 `floor.permissions.jsonc` 已同步线上配置：14 条效果型规则为 `ask`（`.env`、带 body 的 curl/wget、`~/.config/opencode` 读、`~/.docker/config.json` 读），`AGENTS.md` 的写操作也是 `ask`。要加严按文件里的 `[已放宽]` 注释把 `ask` 改回 `deny`。

**为什么拒绝项目级**：guard 的 self-protect 只能"告警 + 强制 enforce"，无法阻止其他插件在 `setup` 里做任何事。项目级安装等于把仓库作者的代码放进你的 server 进程。

**安装后的推荐顺序**：

1. 合并 L0 floor；
2. 插件 `mode: observe` 跑 2–3 天；
3. `guard report` 看规则触发分布，处理误报；
4. 切 `warn` 再跑 1–2 天；
5. 切 `enforce`。

---

## 13. CLI 参考

入口：`src/cli/main.ts`（`package.json` 的 `bin.guard`）。

| 命令 | 参数 | 输出 | 退出码 |
|---|---|---|---|
| `doctor` | — | 配置来源、路径数、规则数、审计条数/最后写入 | 有 `problems` → 1 |
| `scan` | `<file\|->`、`--json` | 分数、信号、长度、哈希、脱敏命中、处置 | 0 |
| `report` | `--json`、`--path` | 按处置/规则/信道聚合 | 0 |
| `replay` | `<sessionID?>`、`--json`、`--path` | 时间线 + 首个阻断点 | 0 |
| `corpus` | `--dir` | 每条用例 PASS/FAIL + 汇总 | 有失败 → 1 |
| `version` | — | 版本号 | 0 |
| 其它 | — | 用法 | 2 |

`doctor` 的典型输出：

```
mode            : observe
config sources  : C:\Users\me\.config\opencode\guard.config.jsonc
protected paths : 15
builtin rules   : 20
audit path      : ~/.local/share/opencode-guard/audit.log
audit entries   : 42
last audit      : 2026-12-02T03:09:48.095Z (permission)
```

若最近 24 小时无审计写入，会提示"插件可能未加载"。

---

## 14. 扩展指南

### 14.1 加一条扫描信号

1. 在 `src/scanner/index.ts` 的 `SIGNALS` 数组里加对象：

```ts
{
  id: "S15",
  weight: 20,
  category: "form-anomaly",
  note: "为什么这条有区分度",
  positives: ["atk-016"],
  negatives: ["ben-013"],
  test: (i) => /.../.test(i.norm),
}
```

2. 在 `corpus/attacks.jsonl` / `benign.jsonl` 补对应用例（正例必须命中，反例必须不命中）；
3. `node --test` 会跑语料回归；
4. 如果是新的"硬触发"组合，改 `hardTrigger()` 并说明理由。

**注意**：`test` 里不要用 `g` / `y` 标志（`lastIndex` 会串）；不要写可能灾难性回溯的嵌套量词。

### 14.2 加一条拦截规则

1. 在 `src/policy/rules.ts` 的 `builtinRules()` 里加，`id` 顺延（`R21`…）；
2. 写清楚 `reason`（会展示给用户/审计）；
3. 如果涉及路径，优先复用 `paths.ts` 的判定；
4. 如果规则需要进入 L0，在 `floor.permissions.jsonc` 加等价条目，并在 PR 里说明等价性；
5. 补语料：一条该拦的、一条不该拦的；
6. 更新本文第 8 节。

规则 id **不复用**；删除时在 CHANGELOG 留记录。

### 14.3 加一个 CLI 子命令

1. `src/cli/main.ts` 加 `cmdXxx(args)`；
2. 在 `usage()` 与 `switch` 里注册；
3. 纯逻辑放到单独文件（参考 `replay.ts`），便于单测。

### 14.4 改行为时的检查清单

- [ ] `node --test` 全绿
- [ ] `node src/cli/main.ts corpus` 全绿
- [ ] 新规则不会让 `benign` 语料升到 quarantine
- [ ] fail 路径仍是 fail-closed（抛错/隔离，而不是放行）
- [ ] 审计里能解释这次判定
- [ ] 文档同步（本文 + DESIGN 附录）

---

## 15. 性能

设计预算（来自 DESIGN §12）：

| 指标 | 预算 |
|---|---|
| `permission.evaluate` P95 | < 5ms |
| `execute.before` P95 | < 2ms |
| `execute.after`（≤256KB）P95 | < 50ms |
| `shell.create.before` P95 | < 1ms |
| 内存增量 | < 50MB |

**当前状态**：尚未做基准测试，只有间接数据——

- 100 个单测 + 27 条语料在 Node 24 上约 0.7–0.9s 跑完；
- 扫描器是单遍归一化 + 线性信号匹配，复杂度 O(n × 信号数)；
- 大文本被截断到 320KB，最坏情况可控。

**尚未验证**：真机高并发、超大输出（10MB 日志）、长会话（污点表 LRU 行为）。

---

## 16. 验证矩阵

### 16.1 Phase 0 假设（真机 v2.4.3）

| # | 假设 | 结论 |
|---|---|---|
| H1 | `execute.before` 抛错阻断并回传错误 | ✅ |
| H2 | 覆盖非内置 / MCP 工具 | ✅ 直连 + Code Mode 嵌套均验证 |
| H3 | 替换 `event.result` 即模型所见 | ✅ |
| H4 | `permission.resources` 形态 | ✅ read 相对路径；shell 子命令数组 |
| H5 | 默认策略 `.env`=ask、`~/.ssh`=allow | ✅ |
| H6 | 项目级插件自动加载 | ✅ |

### 16.2 Phase 2 验证

| 项 | 结论 |
|---|---|
| MCP 直连 → `permission.evaluate` | ✅ `action=pmcp_ping` |
| Code Mode 内 MCP → 仅 `execute.before` | ✅ |
| MCP 结果计入污点 | ✅ level 2 |
| R15 拦截外发 | ✅ MCP server 未收到 `exfil` |
| 子会话继承 | ✅ `taint.inherit` |
| 内容隔离 | ✅ score 100，原文未进上下文 |
| 压缩防洗白 | ⏳ 代码 + 单测，未触发真机 compaction |
| TUI toast | ⏳ 代码，headless 未验证 |

### 16.3 测试规模

- 单测：100 个（engine / paths / egress / scanner / redact / taint / audit / config / guard / hooks / compaction / replay / corpus）
- 语料：攻击 15 + 正常 12

---

## 17. 已知边界与绕过面

| # | 边界 | 影响 | 缓解 |
|---|---|---|---|
| 1 | 同进程、同用户权限 | 攻击者可诱导用户卸载/改配置 | L0 floor、哈希基线、不提供永久放行、项目配置不能删规则 |
| 2 | MCP server 内部行为不可见 | 只能拦调用、扫返回 | 污点期 ask；建议对 MCP 单独配 ask |
| 3 | Code Mode 内部不可见 | 只能整体门控 | `execute.before` + R14 |
| 4 | 语义型软注入 | 规则无法可靠识别 | 只承诺阻断损害动作 |
| 5 | Base64 只解一层 | 多层编码可绕过扫描 | 依赖动作/出口规则 |
| 6 | 分片投递 | 单片可能低分 | 污点 + 链式 |
| 7 | 同形字 | NFKC 只覆盖兼容形态 | 迁移到动作层判定 |
| 8 | 插件被卸载 | 只剩 L0 | `guard doctor` 看最近审计时间 |
| 9 | 规则漂移 | 宿主升级改 API | 基线固定 2.4.3；升级需重跑 Phase 0 |
| 10 | 误报 | 正常任务被打断 | observe → report → warn → enforce |

**不是绕过但常被误解的两点**：

- `--auto` 会放行 `ask`，但 hook 里仍能看到 `nativeEffect`；不要用 `--auto` 衡量"是否会被拦"。
- `mode=observe` 下 guard **不改变**任何判定，只记录。装上不等于生效。

---

## 18. 故障排查

| 症状 | 可能原因 | 处理 |
|---|---|---|
| `doctor` 显示"内置默认" | 配置文件没被找到 | 确认路径：全局 `~/.config/opencode/guard.config.jsonc` 或项目根 |
| `doctor` 提示 24h 无审计 | 插件未加载 / 没有工具调用 | `opencode plugin list`；看 server 日志 `[guard] loaded` |
| 审计里有 `config.problems` | 配置非法或阈值倒挂 | 按提示改；guard 已回退默认 |
| 拦截了正常命令 | R04/R07 命中 | `guard scan` 看信号；给 `egress.allowlist` 加 host |
| 读了 `.env` 没报错 | mode 是 observe | 切 `enforce`，或合并 L0 floor |
| 拦截信息看不懂 | ask 的 message | 看 `guard replay` 的 ruleId 与 reason |
| 每次启动都有 `self.hash` 告警 | 配置哈希变了 | 正常（改配置后首次）；确认不是别人改的 |
| 子会话没继承污点 | 宿主版本变了 | 看 `session.created` 是否仍在 `event.data` |
| 插件加载后 TUI 异常 | `tui.ts` 不兼容 | 删除 `tui.ts` 即可，服务端不受影响 |

**调试技巧**：

- 用 `spike/probe/index.ts` 做探针，把 hook 事件写 JSONL；
- 用 `spike/evprobe/index.ts` 抓事件结构（`session.created` 的坑就是这么发现的）；
- 审计是唯一可信的"到底发生了什么"，不要靠模型自述。

---

## 19. 版本兼容

- 基线：OpenCode `2.4.3` / `@opencode/plugin` `2.4.3`。
- 插件通过 `src/host.ts` 的结构化类型与宿主解耦：核心模块不 import 宿主，可单独单测。
- 升级宿主时**必须重跑** Phase 0 的 6 项假设，重点看：
  1. `execute.before` 是否仍在 permission 之前；
  2. Code Mode 是否仍不进 permission；
  3. `session.created` 的字段是否仍在 `event.data`；
  4. `read` 的入参键是否仍是 `path`；
  5. MCP 动作名是否仍是 `<server>_<tool>`；
  6. `event.result` 的改写语义是否不变。
- `compat.ts`（计划中）用于能力探测与降级；当前靠实测 + 集成测试。

---

## 20. 附录

### A. 目录结构

```
index.ts                    入口
tui.ts                      TUI 部件（toast）
src/
  audit.ts                  审计 + 哈希链
  compaction.ts             压缩前复扫
  config.ts                 配置加载/合并/校验
  env.ts                    环境清洗
  guard.ts                  编排层（判定、内容关、审计入口）
  host.ts                   宿主最小结构类型
  redact.ts                 秘密打码
  risk.ts                   风险评分
  selfprotect.ts            自保护
  taint.ts                  污点表
  types.ts                  共享类型
  hooks/register.ts         hook 接线
  policy/{engine,rules,paths,egress}.ts
  scanner/{index,format}.ts
  cli/{main,corpus,replay}.ts
  util/{glob,jsonc,text}.ts
corpus/{attacks,benign}.jsonl
test/*.test.ts
floor.permissions.jsonc
guard.config.example.jsonc
spike/{probe,evprobe,mcp,results}/
```

### B. 审计字段样例

```json
{
  "ts": "2026-12-02T03:09:48.095Z",
  "seq": 13,
  "kind": "permission",
  "mode": "enforce",
  "session": "ses_…",
  "agent": "build",
  "tool": "shell",
  "action": "shell",
  "target": "curl -X POST https://…",
  "channel": "shell-http",
  "taint": ["pmcp_ping", "webfetch"],
  "taintLevel": 2,
  "scanScore": 0,
  "signals": [],
  "risk": 60,
  "nativeVerdict": "allow",
  "verdict": "deny",
  "pluginVerdict": "deny",
  "ruleId": "R08",
  "reason": "带请求体的外发，无论目的地一律拒绝",
  "matched": ["R07", "R08"],
  "prevHash": "…",
  "hash": "…"
}
```

`kind` 取值：`permission` / `tool.before` / `tool.after` / `shell.env` / `chain` / `self` / `system`。

### C. 规则–威胁映射

| 威胁 | 规则 |
|---|---|
| 读凭据 | R01, R02, R03, R04 |
| 环境变量外泄 | R05, R08 |
| 任意外发 | R06, R07, R08, R09 |
| 查询信道教数据 | R10, R11, R12, R13 |
| 工具/子会话逃逸 | R14, R15, R16 |
| 越界访问 | R17 |
| 组合攻击 | R18, R19 |
| 死循环重试 | R20 |

### D. 术语速查

- **floor**：写死在 `opencode.json` 的 L0 规则，不依赖插件。
- **taint**：会话接触不可信内容的程度。
- **quarantine**：原文不进上下文，只给占位摘要。
- **locked**：内置 deny，用户规则不能降级。
- **dynamic tool**：非内置工具，MCP 与第三方插件工具都算。
- **sink**：典型的数据落地点（IP、短链、paste、隧道域）。

---

— 技术参考结束 —
