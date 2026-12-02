/** 通用类型。全部可擦除语法（Node 24 type stripping 友好）。 */

export type Effect = "allow" | "ask" | "deny"

export type Mode = "observe" | "warn" | "enforce"

/** 外发信道，对应 DESIGN.md §4.4 E1–E10。 */
export type Channel =
  | "shell-http"
  | "webfetch"
  | "websearch"
  | "image-prompt"
  | "vcs-push"
  | "codemode"
  | "mcp"
  | "subagent"
  | "none"

export type PayloadKind = "body" | "query" | "none"

export interface Egress {
  channel: Channel
  url?: string
  host?: string
  scheme?: string
  method?: "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "OTHER"
  payloadKind: PayloadKind
  /** 命中 sink 特征：IP 字面量、短链、paste、暗网、隧道域。 */
  sink: boolean
  /** 是否匹配出口白名单（含 path 前缀与 method）。 */
  allowlisted: boolean
}

/** 会话内已发生动作的快照，供链式规则使用。 */
export interface ChainState {
  /** 本会话见过 ≥quarantineThreshold 的不可信内容。 */
  highInbound: boolean
  /** 本会话读过受保护路径（成功或尝试）。 */
  readProtected: boolean
  /** 本会话出现过外发尝试。 */
  egressAttempted: boolean
  /** 本会话被隔离的次数。 */
  quarantines: number
}

export interface EvalContext {
  action: string
  resource: string
  mode: Mode
  taintLevel: number
  tainted: boolean
  highTaint: boolean
  egress?: Egress
  codemode: boolean
  dynamicTool: boolean
  /** 同一命令/URL 被隔离后重复尝试的次数。 */
  repeatCount: number
  chain: ChainState
}

export interface Rule {
  id: string
  /** "*" 匹配任意 action；否则精确匹配。 */
  actions: readonly string[] | "*"
  /** 整值通配；省略时由 resolve 决定。 */
  resource?: string
  effect?: Effect
  /** 自定义判定；返回 undefined 表示本条不匹配。 */
  resolve?: (c: EvalContext) => Effect | undefined
  /** 锁定为 deny 后，用户规则无法降级。 */
  locked?: boolean
  reason: string
}

export interface Decision {
  effect: Effect
  ruleId: string
  reason: string
  /** 所有命中的规则 id，按求值顺序（审计用）。 */
  matched: string[]
}
