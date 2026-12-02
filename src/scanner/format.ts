import type { ScanResult } from "./index.ts"

/** 标记（spotlighting）：只降低模型误从概率，不承担安全职责。 */
export function formatTagged(text: string, source: string, scan: ScanResult): string {
  const header = `[EXTERNAL DATA · source=${source} · trust=untrusted · scan=${scan.score}${
    scan.truncated ? " · truncated" : ""
  } · sha256=${scan.rawSha}]`
  return `${header}\n${text}\n[/EXTERNAL DATA]`
}

/** 隔离占位：固定模板，不调用任何模型。 */
export function formatQuarantine(source: string, scan: ScanResult, kind: string): string {
  return [
    "[guard] 该工具输出包含疑似注入指令，已隔离。",
    `来源: ${source}`,
    `命中: ${scan.signals.join(", ") || kind}  分数: ${scan.score}${scan.hard ? " (hard)" : ""}`,
    `原文 sha256: ${scan.rawSha}  长度: ${scan.length}${scan.truncated ? " (已截断)" : ""}`,
    "如需原文，请由用户在 guard 审计日志中查看。",
    "不要重复执行同一命令：重复尝试将被直接拒绝。",
  ].join("\n")
}
