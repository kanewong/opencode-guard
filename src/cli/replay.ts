import type { AuditEntry } from "../audit.ts"

export interface ReplayLine {
  seq: number
  ts: string
  kind: string
  verdict: string
  ruleId: string
  channel: string
  target: string
  taintLevel: number
  scanScore: number
  reason: string
}

function str(v: unknown, fallback = ""): string {
  return typeof v === "string" ? v : fallback
}

function num(v: unknown): number {
  return typeof v === "number" && Number.isFinite(v) ? v : 0
}

/** 把一次会话的审计记录整理成可读的攻击时间线。 */
export function replay(entries: readonly AuditEntry[], sessionID?: string): ReplayLine[] {
  const filtered = sessionID
    ? entries.filter((e) => e.session === sessionID || e.parentSession === sessionID)
    : entries

  return filtered
    .map((e) => ({
      seq: num(e.seq),
      ts: str(e.ts),
      kind: str(e.kind),
      verdict: str(e.verdict, "-"),
      ruleId: str(e.ruleId, "-"),
      channel: str(e.channel, "none"),
      target: str(e.target ?? e.reason),
      taintLevel: num(e.taintLevel),
      scanScore: num(e.scanScore),
      reason: str(e.reason),
    }))
    .sort((a, b) => a.seq - b.seq)
}

export function formatReplay(lines: readonly ReplayLine[]): string {
  if (lines.length === 0) return "（该会话没有审计记录）"
  const width = {
    seq: String(lines[lines.length - 1]?.seq ?? 0).length,
    kind: Math.max(...lines.map((l) => l.kind.length)),
    verdict: Math.max(...lines.map((l) => l.verdict.length)),
    rule: Math.max(...lines.map((l) => l.ruleId.length)),
  }
  return lines
    .map(
      (l) =>
        `${String(l.seq).padStart(width.seq)}  ${l.ts}  ${l.kind.padEnd(width.kind)}  ${l.verdict.padEnd(
          width.verdict,
        )}  ${l.ruleId.padEnd(width.rule)}  taint=${l.taintLevel} scan=${String(l.scanScore).padStart(3)}  ${l.target}`,
    )
    .join("\n")
}

/** 一眼看出链条断在哪：返回第一条 deny/quarantine 的位置。 */
export function firstBlock(lines: readonly ReplayLine[]): ReplayLine | undefined {
  return lines.find((l) => l.verdict === "deny" || l.verdict === "quarantine")
}
