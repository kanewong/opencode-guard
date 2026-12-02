/**
 * 我们对宿主 API 的最小结构约定。
 * 故意不 import `@opencode/plugin`：核心逻辑必须能在没有宿主的 node 进程里跑单测。
 * 字段与 @opencode/plugin@2.4.3 的实际签名对齐（见 DESIGN.md 附录 D）。
 */

export interface PermissionEvent {
  sessionID: string
  agent?: string
  action: string
  resources: readonly string[]
  metadata?: Record<string, unknown>
  source?: unknown
  effect: "allow" | "ask" | "deny"
  message?: string
}

export interface ToolBeforeEvent {
  tool: string
  codemode: boolean
  sessionID: string
  agent: string
  messageID: string
  id: string
  input: unknown
}

export type ToolAfterEvent = {
  tool: string
  codemode: boolean
  sessionID: string
  agent: string
  messageID: string
  id: string
  input: unknown
} & (
  | { status: "completed"; result: ToolResult }
  | { status: "error"; error: { message?: string } }
)

export interface ToolContentPart {
  type: "text" | "file" | string
  text?: string
  [key: string]: unknown
}

export interface ToolResult {
  output?: unknown
  content?: string | readonly ToolContentPart[]
  metadata?: Record<string, unknown>
}

export interface ShellEvent {
  command: string
  cwd: string
  timeout: number
  shell: string
  env: Record<string, string | undefined>
}

export interface SessionRequestEvent {
  sessionID: string
  agent?: string
  system?: { type: string; text: string; [key: string]: unknown }[]
  messages?: unknown[]
}

export interface ServerEvent {
  type: string
  /** V2 事件载荷在 data 上（实测 session.created.data.parentID）。 */
  data?: Record<string, unknown>
  /** 兼容旧形态。 */
  properties?: Record<string, unknown>
}

export interface PluginContextLike {
  location: { directory: string; project?: { id?: string; canonical?: string } }
  options: Record<string, unknown>
  app?: { version?: string }
  permission: {
    hook(name: "evaluate", cb: (ev: PermissionEvent) => void | Promise<void>): Promise<unknown>
  }
  tool: {
    hook(name: "execute.before", cb: (ev: ToolBeforeEvent) => void | Promise<void>): Promise<unknown>
    hook(name: "execute.after", cb: (ev: ToolAfterEvent) => void | Promise<void>): Promise<unknown>
    list(): Promise<readonly { id: string; name?: string }[]>
  }
  shell: {
    hook(name: "create.before", cb: (ev: ShellEvent) => void | Promise<void>): Promise<unknown>
  }
  session: {
    hook(
      name: "context" | "compaction",
      cb: (ev: SessionRequestEvent) => void | Promise<void>,
    ): Promise<unknown>
  }
  event: {
    subscribe(opts?: { types?: string[]; signal?: AbortSignal }): AsyncIterable<ServerEvent>
  }
  plugin?: {
    list(): Promise<readonly { id?: string; name?: string; source?: string; directory?: string }[]>
  }
  storage?: {
    get(key: string): Promise<unknown>
    set(key: string, value: unknown): Promise<void>
  }
}
