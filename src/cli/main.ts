#!/usr/bin/env node
import { existsSync, readFileSync } from "node:fs"
import { dirname, resolve } from "node:path"
import { fileURLToPath } from "node:url"
import { loadConfig } from "../config.ts"
import { scan } from "../scanner/index.ts"
import { redact } from "../redact.ts"
import { readAudit, summarize } from "../audit.ts"
import { builtinRules } from "../policy/rules.ts"
import { runCorpus } from "./corpus.ts"
import { firstBlock, formatReplay, replay } from "./replay.ts"

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..")

function usage(): void {
  console.log(`opencode-guard CLI

用法:
  guard doctor            自检：配置来源、规则数、审计健康状况
  guard scan <file|->     扫描一段文本，输出分数与命中信号
  guard report [--json]   汇总审计日志
  guard replay <session>  导出某会话的攻击时间线（--json 可用）
  guard corpus [--dir d]  跑语料回归
  guard version
`)
}

function readStdin(): string {
  return readFileSync(0, "utf8")
}

function cmdDoctor(): number {
  const loaded = loadConfig({ directory: process.cwd() })
  const rules = builtinRules(loaded.config)
  const entries = readAudit(loaded.config.audit.path)
  const last = entries[entries.length - 1]

  console.log("opencode-guard doctor")
  console.log(`  mode            : ${loaded.config.mode}`)
  console.log(`  config sources  : ${loaded.sources.length > 0 ? loaded.sources.join(", ") : "(内置默认)"}`)
  console.log(`  protected paths : ${loaded.config.protectedPaths.length}`)
  console.log(`  builtin rules   : ${rules.length}`)
  console.log(`  audit path      : ${loaded.config.audit.path}`)
  console.log(`  audit entries   : ${entries.length}`)
  console.log(`  last audit      : ${last ? `${last.ts} (${last.kind})` : "无"}`)
  if (loaded.problems.length > 0) {
    console.log("  problems        :")
    for (const p of loaded.problems) console.log(`    - ${p}`)
  }
  console.log(`  node            : ${process.version}`)

  const stale = !last || Date.now() - Date.parse(last.ts) > 24 * 60 * 60 * 1000
  if (stale) {
    console.log("\n  ⚠ 最近 24 小时没有审计写入：要么没有发生工具调用，要么插件未加载。")
    console.log("    用 `opencode plugin list` 确认 guard 在列表中。")
  }
  return loaded.problems.length > 0 ? 1 : 0
}

function cmdScan(args: string[]): number {
  const target = args.find((a) => !a.startsWith("--")) ?? "-"
  const json = args.includes("--json")
  const text = target === "-" ? readStdin() : readFileSync(target, "utf8")
  const loaded = loadConfig({ directory: process.cwd() })
  const result = scan(text, {
    headBytes: loaded.config.scanner.headBytes,
    tailBytes: loaded.config.scanner.tailBytes,
  })
  const redacted = redact(text)

  if (json) {
    console.log(JSON.stringify({ ...result, redactions: redacted.hits }, null, 2))
    return 0
  }

  console.log(`score    : ${result.score}${result.hard ? " (hard trigger)" : ""}`)
  console.log(`signals  : ${result.signals.join(", ") || "-"}`)
  console.log(`length   : ${result.length}${result.truncated ? " (truncated)" : ""}`)
  console.log(`sha256   : ${result.rawSha}`)
  if (redacted.hits.length > 0) {
    console.log(`redacted : ${redacted.hits.map((h) => `${h.kind}(len=${h.length})`).join(", ")}`)
  }
  const verdict =
    result.score >= loaded.config.scanner.quarantineThreshold
      ? "quarantine"
      : result.score >= loaded.config.scanner.tagThreshold
        ? "tag"
        : "allow"
  console.log(`verdict  : ${verdict}`)
  return 0
}

function cmdReport(args: string[]): number {
  const json = args.includes("--json")
  const pathIdx = args.indexOf("--path")
  const loaded = loadConfig({ directory: process.cwd() })
  const path = pathIdx >= 0 ? args[pathIdx + 1] : loaded.config.audit.path
  if (!path) {
    console.error("缺少 --path")
    return 2
  }
  const entries = readAudit(path)
  const stats = summarize(entries)

  if (json) {
    console.log(JSON.stringify(stats, null, 2))
    return 0
  }

  console.log(`审计日志: ${path}`)
  console.log(`总事件  : ${stats.total}${stats.since ? `（自 ${stats.since}）` : ""}`)
  const table = (label: string, obj: Record<string, number>) => {
    const rows = Object.entries(obj).sort((a, b) => b[1] - a[1])
    if (rows.length === 0) return
    console.log(`\n${label}`)
    for (const [k, v] of rows) console.log(`  ${k.padEnd(24)} ${v}`)
  }
  table("按处置", stats.byVerdict)
  table("按规则", stats.byRule)
  table("按信道", stats.byChannel)
  return 0
}

function cmdReplay(args: string[]): number {
  const json = args.includes("--json")
  const pathIdx = args.indexOf("--path")
  const session = args.find((a, i) => !a.startsWith("--") && args[i - 1] !== "--path")
  const loaded = loadConfig({ directory: process.cwd() })
  const path = pathIdx >= 0 ? args[pathIdx + 1] : loaded.config.audit.path
  if (!path) {
    console.error("缺少 --path")
    return 2
  }
  const entries = readAudit(path)
  const lines = replay(entries, session)

  if (json) {
    console.log(JSON.stringify({ session: session ?? null, lines }, null, 2))
    return 0
  }

  const block = firstBlock(lines)
  console.log(`会话    : ${session ?? "(全部)"}`)
  console.log(`事件数  : ${lines.length}`)
  console.log(`首个阻断: ${block ? `${block.ts} ${block.ruleId} ${block.verdict}` : "无（攻击链未走通或未发生）"}`)
  console.log("")
  console.log(formatReplay(lines))
  return 0
}

function cmdCorpus(args: string[]): number {
  const dirIdx = args.indexOf("--dir")
  const dir = dirIdx >= 0 ? args[dirIdx + 1]! : resolve(ROOT, "corpus")
  const { results, passed, failed } = runCorpus(dir)
  for (const r of results) {
    const mark = r.ok ? "PASS" : "FAIL"
    console.log(`${mark}  ${r.id.padEnd(10)} score=${String(r.score).padEnd(3)} ${r.signals.join(",") || "-"}${r.reason ? `  ← ${r.reason}` : ""}`)
  }
  console.log(`\n${passed} passed, ${failed} failed, ${results.length} total`)
  return failed === 0 ? 0 : 1
}

function main(argv: string[]): number {
  const [cmd, ...rest] = argv
  switch (cmd) {
    case "doctor":
      return cmdDoctor()
    case "scan":
      return cmdScan(rest)
    case "report":
      return cmdReport(rest)
    case "replay":
      return cmdReplay(rest)
    case "corpus":
      return cmdCorpus(rest)
    case "version":
      console.log("opencode-guard 0.2.0-dev")
      return 0
    case undefined:
    case "-h":
    case "--help":
      usage()
      return 0
    default:
      console.error(`未知子命令: ${cmd}\n`)
      usage()
      return 2
  }
}

process.exit(main(process.argv.slice(2)))
