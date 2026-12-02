import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, statSync, unlinkSync } from "node:fs"
import { createHash } from "node:crypto"
import { dirname } from "node:path"
import { expandConfigPath } from "./config.ts"

export interface AuditOptions {
  path: string
  maxBytes: number
  retentionDays: number
  onError?: (error: Error) => void
}

export interface AuditEntry {
  seq: number
  ts: string
  kind: string
  prevHash: string
  hash: string
  [key: string]: unknown
}

/**
 * JSONL 审计日志，行间哈希链。
 * 同步追加：保证链序稳定，量小（一次工具调用 1–3 行）不构成瓶颈。
 */
export class Auditor {
  readonly path: string
  private readonly maxBytes: number
  private readonly retentionDays: number
  private readonly onError?: (error: Error) => void
  private prevHash = "genesis"
  private seq = 0
  private initialized = false
  private failedOnce = false

  constructor(opts: AuditOptions) {
    this.path = expandConfigPath(opts.path)
    this.maxBytes = opts.maxBytes
    this.retentionDays = opts.retentionDays
    this.onError = opts.onError
  }

  init(): void {
    if (this.initialized) return
    this.initialized = true
    try {
      mkdirSync(dirname(this.path), { recursive: true })
      this.prune()
      if (existsSync(this.path)) {
        const raw = readFileSync(this.path, "utf8")
        const lines = raw.split("\n").filter((l) => l.trim().length > 0)
        const last = lines[lines.length - 1]
        if (last) {
          try {
            const parsed = JSON.parse(last) as { hash?: string; seq?: number }
            if (typeof parsed.hash === "string") this.prevHash = parsed.hash
            if (typeof parsed.seq === "number") this.seq = parsed.seq
          } catch {
            // 尾部损坏：保留现状，链会在这里重新起头
          }
        }
      }
    } catch (e) {
      this.report(e as Error)
    }
  }

  private prune(): void {
    if (this.retentionDays <= 0) return
    const cutoff = Date.now() - this.retentionDays * 24 * 60 * 60 * 1000
    for (let i = 1; i < 100; i++) {
      const candidate = `${this.path}.${i}`
      if (!existsSync(candidate)) continue
      try {
        if (statSync(candidate).mtimeMs < cutoff) unlinkSync(candidate)
      } catch {
        // 忽略
      }
    }
  }

  private rotateIfNeeded(): void {
    try {
      if (!existsSync(this.path)) return
      if (statSync(this.path).size < this.maxBytes) return
      renameSync(this.path, `${this.path}.1`)
    } catch {
      // 轮转失败不阻塞写入
    }
  }

  write(kind: string, data: Record<string, unknown>): AuditEntry | undefined {
    this.init()
    try {
      this.rotateIfNeeded()
      const base: Record<string, unknown> = {
        ts: new Date().toISOString(),
        seq: this.seq + 1,
        kind,
        ...data,
      }
      const hash = createHash("sha256")
        .update(this.prevHash, "utf8")
        .update(JSON.stringify(base), "utf8")
        .digest("hex")
      const entry: AuditEntry = { ...(base as Omit<AuditEntry, "hash" | "prevHash">), prevHash: this.prevHash, hash }
      appendFileSync(this.path, `${JSON.stringify(entry)}\n`, "utf8")
      this.prevHash = hash
      this.seq += 1
      this.failedOnce = false
      return entry
    } catch (e) {
      this.report(e as Error)
      return undefined
    }
  }

  /** enforce 模式下用于 fail-closed 判定。 */
  get healthy(): boolean {
    return !this.failedOnce
  }

  private report(error: Error): void {
    this.failedOnce = true
    this.onError?.(error)
  }
}

export function readAudit(path: string): AuditEntry[] {
  const full = expandConfigPath(path)
  if (!existsSync(full)) return []
  const out: AuditEntry[] = []
  for (const line of readFileSync(full, "utf8").split("\n")) {
    if (!line.trim()) continue
    try {
      out.push(JSON.parse(line) as AuditEntry)
    } catch {
      // 跳过损坏行
    }
  }
  return out
}

export interface AuditStats {
  total: number
  byVerdict: Record<string, number>
  byRule: Record<string, number>
  byChannel: Record<string, number>
  since?: string
}

export function summarize(entries: readonly AuditEntry[]): AuditStats {
  const byVerdict: Record<string, number> = {}
  const byRule: Record<string, number> = {}
  const byChannel: Record<string, number> = {}
  for (const e of entries) {
    const verdict = typeof e.verdict === "string" ? e.verdict : "unknown"
    byVerdict[verdict] = (byVerdict[verdict] ?? 0) + 1
    const rule = typeof e.ruleId === "string" ? e.ruleId : "none"
    byRule[rule] = (byRule[rule] ?? 0) + 1
    const channel = typeof e.channel === "string" ? e.channel : "none"
    byChannel[channel] = (byChannel[channel] ?? 0) + 1
  }
  const stats: AuditStats = { total: entries.length, byVerdict, byRule, byChannel }
  const first = entries[0]?.ts
  if (typeof first === "string") stats.since = first
  return stats
}
