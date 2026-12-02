import { homedir } from "node:os"

/**
 * 整值通配匹配，语义对齐 OpenCode V2 权限规则：
 * `*` 匹配任意字符（含 `/`），`?` 匹配单个字符，其余按字面量。
 * Windows 下大小写不敏感（对齐宿主行为）。
 */
const FLAGS = process.platform === "win32" ? "i" : ""

const cache = new Map<string, RegExp>()

export function globToRegExp(pattern: string): RegExp {
  const cached = cache.get(pattern)
  if (cached) return cached

  let source = ""
  for (const ch of pattern) {
    if (ch === "*") source += ".*"
    else if (ch === "?") source += "."
    else source += ch.replace(/[.+^${}()|[\]\\]/g, "\\$&")
  }
  const re = new RegExp(`^${source}$`, FLAGS)
  cache.set(pattern, re)
  return re
}

export function matchGlob(pattern: string, value: string): boolean {
  return globToRegExp(pattern).test(value)
}

export function matchAny(patterns: readonly string[], value: string): boolean {
  for (const p of patterns) if (matchGlob(p, value)) return true
  return false
}

/** 展开 `~` 与 `$HOME`，并把反斜杠归一为 `/`。 */
export function expandHome(input: string): string {
  const home = homedir().replace(/\\/g, "/")
  let out = input.replace(/\\/g, "/")
  if (out === "~") out = home
  else if (out.startsWith("~/")) out = `${home}/${out.slice(2)}`
  if (out.startsWith("$HOME/")) out = `${home}/${out.slice(6)}`
  else if (out === "$HOME") out = home
  return out
}

/** 相对路径按 base 解析为绝对路径（不触盘，纯字符串）。 */
export function toAbsolute(base: string, p: string): string {
  const norm = expandHome(p)
  if (/^[a-zA-Z]:\//.test(norm) || norm.startsWith("/")) return norm
  const b = expandHome(base).replace(/\/+$/, "")
  return `${b}/${norm}`.replace(/\/{2,}/g, "/")
}

/** 保留 home 前缀的相对写法，便于规则可读性（"~/x" 与 "C:/Users/me/x" 都能量到）。 */
export function homeRelative(abs: string): string {
  const home = homedir().replace(/\\/g, "/")
  const norm = abs.replace(/\\/g, "/")
  return norm.startsWith(`${home}/`) ? `~/${norm.slice(home.length + 1)}` : norm
}
