#!/usr/bin/env node
/**
 * 校验 floor.permissions.jsonc：
 *  - 注释剥离后必须是合法 JSON
 *  - 每条规则都有 action / resource / effect
 *  - effect 只能是 allow | ask | deny
 *  - 重复的 (action, resource) 给出警告（last-match-wins 会让前一条永远不生效）
 *
 * 用法：node scripts/check-floor.mjs
 */
import { readFileSync } from "node:fs"

const FLOOR = new URL("../floor.permissions.jsonc", import.meta.url)
const EFFECTS = new Set(["allow", "ask", "deny"])

/** 剥离 // 与 /* *\/ 注释，跳过字符串内部。 */
function stripJsonComments(src) {
  let out = ""
  let inString = false
  let inLine = false
  let inBlock = false

  for (let i = 0; i < src.length; i++) {
    const c = src[i]
    const n = src[i + 1]

    if (inLine) {
      if (c === "\n") {
        inLine = false
        out += c
      }
      continue
    }
    if (inBlock) {
      if (c === "*" && n === "/") {
        inBlock = false
        i++
      }
      continue
    }
    if (inString) {
      out += c
      if (c === "\\") {
        out += n
        i++
      } else if (c === '"') {
        inString = false
      }
      continue
    }
    if (c === '"') {
      inString = true
      out += c
      continue
    }
    if (c === "/" && n === "/") {
      inLine = true
      i++
      continue
    }
    if (c === "/" && n === "*") {
      inBlock = true
      i++
      continue
    }
    out += c
  }
  if (inBlock) throw new Error("未闭合的块注释")
  if (inString) throw new Error("未闭合的字符串")
  return out
}

const errors = []
const warnings = []

let parsed
try {
  parsed = JSON.parse(stripJsonComments(readFileSync(FLOOR, "utf8")))
} catch (e) {
  console.error(`FAIL  解析 floor.permissions.jsonc: ${e.message}`)
  process.exit(1)
}

if (!Array.isArray(parsed.permissions)) {
  console.error("FAIL  顶层缺少 permissions 数组")
  process.exit(1)
}
if (parsed.permissions.length === 0) {
  console.error("FAIL  permissions 为空（绝不静默无规则）")
  process.exit(1)
}

const seen = new Map()
const counts = { allow: 0, ask: 0, deny: 0 }

parsed.permissions.forEach((rule, i) => {
  const at = `permissions[${i}]`
  if (!rule || typeof rule !== "object" || Array.isArray(rule)) {
    errors.push(`${at}: 不是对象`)
    return
  }
  for (const key of ["action", "resource", "effect"]) {
    if (typeof rule[key] !== "string" || rule[key].length === 0) {
      errors.push(`${at}: ${key} 必须是非空字符串`)
    }
  }
  if (typeof rule.effect === "string") {
    if (!EFFECTS.has(rule.effect)) {
      errors.push(`${at}: effect="${rule.effect}" 不是 allow|ask|deny`)
    } else {
      counts[rule.effect]++
    }
  }
  const extra = Object.keys(rule).filter((k) => !["action", "resource", "effect"].includes(k))
  if (extra.length > 0) {
    warnings.push(`${at}: 原生 permissions 不认识字段 ${extra.join(", ")}`)
  }

  const key = `${rule.action}\u0000${rule.resource}`
  if (seen.has(key)) {
    warnings.push(`${at}: 与 permissions[${seen.get(key)}] 重复（${rule.action} / ${rule.resource}），前一条永不生效`)
  } else {
    seen.set(key, i)
  }
})

for (const w of warnings) console.warn(`WARN  ${w}`)
if (errors.length > 0) {
  for (const e of errors) console.error(`FAIL  ${e}`)
  process.exit(1)
}

console.log(
  `OK  ${parsed.permissions.length} 条规则（allow ${counts.allow} / ask ${counts.ask} / deny ${counts.deny}）`,
)
