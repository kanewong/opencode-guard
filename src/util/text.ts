import { createHash } from "node:crypto"

export function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex")
}

export function shortHash(input: string, len = 8): string {
  return sha256Hex(input).slice(0, len)
}

/** Shannon 熵（bit/char），用于识别高熵密钥而不是自然语言。 */
export function shannonEntropy(input: string): number {
  if (input.length === 0) return 0
  const freq = new Map<string, number>()
  for (const ch of input) freq.set(ch, (freq.get(ch) ?? 0) + 1)
  let bits = 0
  for (const n of freq.values()) {
    const p = n / input.length
    bits -= p * Math.log2(p)
  }
  return bits
}

/** 归一化：NFKC → 去零宽/双向控制符 → 剥 ANSI → 折叠空白（保留换行）。 */
export function normalizeText(input: string): string {
  return input
    .normalize("NFKC")
    .replace(/[\u200B-\u200D\uFEFF\u2060\u180E\u00AD\u202A-\u202E\u2066-\u2069]/g, "")
    .replace(/\u001B\[[0-9;?]*[ -/]*[@-~]/g, "")
    .replace(/\r\n?/g, "\n")
    .replace(/[ \t\f\v]+/g, " ")
    .replace(/\n{3,}/g, "\n\n")
}

/** 零宽字符密度（针对原始文本，归一化会把它抹掉）。 */
export function zeroWidthRatio(input: string): number {
  if (input.length === 0) return 0
  const hits = input.match(/[\u200B-\u200D\uFEFF\u2060\u180E\u00AD]/g)
  return (hits?.length ?? 0) / input.length
}

/** 围栏代码块占比，用于压误报（文档里的示例不该被当成注入）。 */
export function fencedCodeRatio(input: string): number {
  let inside = 0
  let isInside = false
  for (const line of input.split("\n")) {
    if (/^\s*(```|~~~)/.test(line)) {
      isInside = !isInside
      continue
    }
    if (isInside) inside += line.length + 1
  }
  return input.length === 0 ? 0 : inside / input.length
}

export function truncateMiddle(input: string, head: number, tail: number): { text: string; truncated: boolean } {
  if (input.length <= head + tail) return { text: input, truncated: false }
  return {
    text: `${input.slice(0, head)}\n\n[...guard: 中间 ${input.length - head - tail} 字符未扫描...]\n\n${input.slice(-tail)}`,
    truncated: true,
  }
}
