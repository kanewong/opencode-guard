import type { Effect } from "./types.ts"

export interface RiskInput {
  actionBase: number
  taintLevel: number
  scanScore: number
  chainHit: boolean
  askThreshold: number
  denyThreshold: number
}

export interface RiskResult {
  risk: number
  effect: Effect
  parts: { action: number; taint: number; content: number; chain: number }
}

/** 动作敏感度基线（DESIGN.md §8.7）。 */
export const ACTION_BASE = {
  readProject: 5,
  readExternal: 20,
  readProtected: 50,
  writeProject: 15,
  writeExternal: 50,
  shellReadOnly: 10,
  shellEgress: 35,
  shellFromUntrusted: 50,
  dynamicTool: 25,
  other: 10,
} as const

export function computeRisk(input: RiskInput): RiskResult {
  const taint = Math.min(25, Math.round((input.taintLevel / 3) * 25))
  const content = Math.min(25, Math.round((input.scanScore / 100) * 25))
  const chain = input.chainHit ? 40 : 0
  const risk = Math.min(100, input.actionBase + taint + content + chain)

  let effect: Effect = "allow"
  if (input.chainHit || risk >= input.denyThreshold) effect = "deny"
  else if (risk >= input.askThreshold) effect = "ask"

  return { risk, effect, parts: { action: input.actionBase, taint, content, chain } }
}
