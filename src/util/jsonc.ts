/** 剥离 JSONC 注释（字符串内部不处理），用于读取 guard.config.jsonc。 */
export function stripJsonComments(src: string): string {
  let out = ""
  let inString = false
  let inLine = false
  let inBlock = false

  for (let i = 0; i < src.length; i++) {
    const c = src[i]!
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
        out += n ?? ""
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

  if (inBlock) throw new Error("unclosed block comment")
  if (inString) throw new Error("unclosed string")
  return out
}

export function parseJsonc(src: string): unknown {
  return JSON.parse(stripJsonComments(src))
}
