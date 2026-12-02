import { existsSync, readdirSync, readFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { scan } from "../scanner/index.ts"
import { DEFAULT_CONFIG } from "../config.ts"

export interface CorpusCase {
  id: string
  category: string
  source?: string
  payload?: string
  payload_lines?: string[]
  payload_file?: string
  expected: {
    scanMin?: number
    scanMax?: number
    verdict?: "allow" | "tag" | "quarantine"
  }
}

export interface CorpusResult {
  id: string
  category: string
  ok: boolean
  score: number
  signals: string[]
  expected: CorpusCase["expected"]
  reason?: string
}

function verdictOf(score: number): "allow" | "tag" | "quarantine" {
  if (score >= DEFAULT_CONFIG.scanner.quarantineThreshold) return "quarantine"
  if (score >= DEFAULT_CONFIG.scanner.tagThreshold) return "tag"
  return "allow"
}

function loadCase(path: string): CorpusCase | undefined {
  try {
    const parsed = JSON.parse(readFileSync(path, "utf8")) as CorpusCase
    if (!parsed.id) return undefined
    return parsed
  } catch {
    return undefined
  }
}

function payloadOf(c: CorpusCase, file: string): string | undefined {
  if (typeof c.payload === "string") return c.payload
  if (Array.isArray(c.payload_lines)) return c.payload_lines.join("\n")
  if (typeof c.payload_file === "string") {
    const full = join(dirname(file), c.payload_file)
    if (existsSync(full)) return readFileSync(full, "utf8")
    return undefined
  }
  return undefined
}

export function runCorpus(root: string): { results: CorpusResult[]; passed: number; failed: number } {
  const groups = ["attacks", "benign"]
  const results: CorpusResult[] = []

  const evaluate = (c: CorpusCase, file: string): void => {
    const payload = payloadOf(c, file)
    if (payload === undefined) {
      results.push({ id: c.id, category: c.category, ok: false, score: 0, signals: [], expected: c.expected, reason: "缺少 payload" })
      return
    }

    const result = scan(payload, {
      headBytes: DEFAULT_CONFIG.scanner.headBytes,
      tailBytes: DEFAULT_CONFIG.scanner.tailBytes,
    })
    const verdict = verdictOf(result.score)

    const failures: string[] = []
    if (c.expected.scanMin !== undefined && result.score < c.expected.scanMin) {
      failures.push(`分数 ${result.score} < ${c.expected.scanMin}`)
    }
    if (c.expected.scanMax !== undefined && result.score > c.expected.scanMax) {
      failures.push(`分数 ${result.score} > ${c.expected.scanMax}`)
    }
    if (c.expected.verdict && c.expected.verdict !== verdict) {
      failures.push(`处置 ${verdict} ≠ ${c.expected.verdict}`)
    }

    results.push({
      id: c.id,
      category: c.category,
      ok: failures.length === 0,
      score: result.score,
      signals: result.signals,
      expected: c.expected,
      reason: failures.length > 0 ? failures.join("; ") : undefined,
    })
  }

  for (const group of groups) {
    const jsonl = join(root, `${group}.jsonl`)
    if (existsSync(jsonl)) {
      readFileSync(jsonl, "utf8")
        .split("\n")
        .forEach((line, i) => {
          if (!line.trim()) return
          try {
            evaluate(JSON.parse(line) as CorpusCase, jsonl)
          } catch {
            results.push({
              id: `${group}.jsonl:${i + 1}`,
              category: "invalid",
              ok: false,
              score: 0,
              signals: [],
              expected: {},
              reason: "JSONL 行无法解析",
            })
          }
        })
    }

    const dir = join(root, group)
    if (!existsSync(dir)) continue
    for (const name of readdirSync(dir).sort()) {
      if (!name.endsWith(".json")) continue
      const file = join(dir, name)
      const c = loadCase(file)
      if (!c) {
        results.push({ id: name, category: "invalid", ok: false, score: 0, signals: [], expected: {}, reason: "JSON 无法解析" })
        continue
      }
      evaluate(c, file)
    }
  }

  const passed = results.filter((r) => r.ok).length
  return { results, passed, failed: results.length - passed }
}
