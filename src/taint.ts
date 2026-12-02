import type { ChainState } from "./types.ts"

export type ActionKind = "read-protected" | "egress" | "recon"

interface SessionState {
  level: number
  maxScore: number
  highInbound: boolean
  readProtected: boolean
  egressAttempted: boolean
  quarantines: number
  sources: Set<string>
  repeat: Map<string, number>
  updated: number
  inheritedFrom?: string
}

export interface InboundInput {
  source: string
  /** 来源等级：web/mcp/external=2，project=1。 */
  sourceLevel: number
  score: number
  tagThreshold: number
  quarantineThreshold: number
}

/** 会话级污点表（内存 LRU，会话结束即丢）。 */
export class TaintStore {
  private readonly sessions = new Map<string, SessionState>()
  private readonly maxSessions: number

  constructor(maxSessions: number) {
    this.maxSessions = Math.max(1, maxSessions)
  }

  private state(sessionID: string): SessionState {
    const existing = this.sessions.get(sessionID)
    if (existing) {
      this.sessions.delete(sessionID)
      this.sessions.set(sessionID, existing)
      return existing
    }
    const created: SessionState = {
      level: 0,
      maxScore: 0,
      highInbound: false,
      readProtected: false,
      egressAttempted: false,
      quarantines: 0,
      sources: new Set(),
      repeat: new Map(),
      updated: Date.now(),
    }
    this.sessions.set(sessionID, created)
    if (this.sessions.size > this.maxSessions) {
      const oldest = this.sessions.keys().next()
      if (!oldest.done) this.sessions.delete(oldest.value)
    }
    return created
  }

  level(sessionID: string): number {
    return this.sessions.get(sessionID)?.level ?? 0
  }

  recordInbound(sessionID: string, input: InboundInput): void {
    const s = this.state(sessionID)
    s.sources.add(input.source)
    s.maxScore = Math.max(s.maxScore, input.score)
    s.updated = Date.now()

    let level = input.sourceLevel
    if (input.score >= input.quarantineThreshold) level = Math.max(level, 3)
    else if (input.score >= input.tagThreshold) level = Math.max(level, 2)

    s.level = Math.max(s.level, level)
    if (input.score >= input.quarantineThreshold) s.highInbound = true
  }

  recordQuarantine(sessionID: string): void {
    const s = this.state(sessionID)
    s.quarantines += 1
    s.highInbound = true
    s.level = Math.max(s.level, 3)
  }

  recordAction(sessionID: string, kind: ActionKind): void {
    const s = this.state(sessionID)
    if (kind === "read-protected") s.readProtected = true
    if (kind === "egress") s.egressAttempted = true
    s.updated = Date.now()
  }

  /** 同一目标被隔离后的重复尝试次数（+1 后返回）。 */
  bumpRepeat(sessionID: string, key: string): number {
    const s = this.state(sessionID)
    const next = (s.repeat.get(key) ?? 0) + 1
    s.repeat.set(key, next)
    return next
  }

  repeatCount(sessionID: string, key: string): number {
    return this.sessions.get(sessionID)?.repeat.get(key) ?? 0
  }

  inherit(childID: string, parentID: string): void {
    if (childID === parentID) return
    const parent = this.sessions.get(parentID)
    if (!parent) return
    const child = this.state(childID)
    child.level = Math.max(child.level, parent.level)
    child.maxScore = Math.max(child.maxScore, parent.maxScore)
    child.highInbound ||= parent.highInbound
    child.readProtected ||= parent.readProtected
    child.egressAttempted ||= parent.egressAttempted
    child.quarantines += parent.quarantines
    for (const src of parent.sources) child.sources.add(src)
    child.inheritedFrom = parentID
    child.updated = Date.now()
  }

  chain(sessionID: string): ChainState {
    const s = this.sessions.get(sessionID)
    return {
      highInbound: s?.highInbound ?? false,
      readProtected: s?.readProtected ?? false,
      egressAttempted: s?.egressAttempted ?? false,
      quarantines: s?.quarantines ?? 0,
    }
  }

  sources(sessionID: string): string[] {
    return [...(this.sessions.get(sessionID)?.sources ?? [])]
  }

  delete(sessionID: string): void {
    this.sessions.delete(sessionID)
  }

  get size(): number {
    return this.sessions.size
  }
}
