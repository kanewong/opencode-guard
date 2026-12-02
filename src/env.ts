import { matchGlob } from "./util/glob.ts"

export interface EnvScrubResult {
  env: Record<string, string | undefined>
  removed: string[]
}

/** 按变量名剔除密钥类环境变量；envAllow 可加回个别变量。 */
export function scrubEnv(
  env: Record<string, string | undefined>,
  scrubPatterns: readonly string[],
  allow: readonly string[],
): EnvScrubResult {
  const removed: string[] = []
  const out: Record<string, string | undefined> = {}

  for (const [name, value] of Object.entries(env)) {
    const upper = name.toUpperCase()
    const allowed = allow.some((p) => matchGlob(p.toUpperCase(), upper))
    const sensitive = scrubPatterns.some((p) => matchGlob(p.toUpperCase(), upper))
    if (sensitive && !allowed) {
      removed.push(name)
      continue
    }
    out[name] = value
  }

  return { env: out, removed }
}
