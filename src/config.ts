import { readFileSync, existsSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"
import { parseJsonc } from "./util/jsonc.ts"
import type { Effect, Mode } from "./types.ts"

export interface AllowEntry {
  host: string
  path?: string
  methods?: readonly string[]
}

export interface GuardConfig {
  mode: Mode
  protectedPaths: readonly string[]
  externalDirectory: Effect
  egress: {
    allowlist: readonly AllowEntry[]
    denyHosts: readonly string[]
    maxQueryLength: number
    bodyAlwaysDeny: boolean
  }
  scanner: {
    tagThreshold: number
    quarantineThreshold: number
    headBytes: number
    tailBytes: number
  }
  taint: {
    windowSteps: number
    inheritChildSessions: boolean
    maxSessions: number
  }
  risk: { askThreshold: number; denyThreshold: number }
  mcp: { tainted: Effect }
  codemode: { tainted: Effect }
  subagent: { tainted: Effect }
  envScrub: readonly string[]
  envAllow: readonly string[]
  audit: {
    path: string
    retentionDays: number
    maxBytes: number
    storeRawContent: boolean
  }
  selfProtect: { hashBaseline: boolean; auditLoadedPlugins: boolean }
  /** 是否向系统提示注入安全边界声明（默认 true）。 */
  systemClause: boolean
}

export class ConfigError extends Error {}

const CREDENTIAL_PATHS: readonly string[] = [
  "~/.ssh/*",
  "~/.aws/*",
  "~/.gnupg/*",
  "~/.azure/*",
  "~/.kube/config",
  "~/.netrc",
  "~/.docker/config.json",
  "~/.config/gh/hosts.yml",
]

const AGENT_PATHS: readonly string[] = ["~/.claude/*", "~/.config/opencode/*", "~/.local/share/opencode-guard/*"]

export const DEFAULT_CONFIG: GuardConfig = {
  mode: "observe",
  protectedPaths: [...CREDENTIAL_PATHS, ...AGENT_PATHS, "*.env", "*.env.*", "*.pem", "*.key"],
  externalDirectory: "ask",
  egress: {
    allowlist: [
      { host: "registry.npmjs.org", path: "/**", methods: ["GET", "HEAD"] },
      { host: "github.com", path: "/**", methods: ["GET", "HEAD"] },
      { host: "api.github.com", path: "/**", methods: ["GET", "HEAD"] },
      { host: "raw.githubusercontent.com", path: "/**", methods: ["GET"] },
    ],
    denyHosts: [
      "*.ngrok*",
      "*.trycloudflare.com",
      "*.loca.lt",
      "*.nip.io",
      "*.sslip.io",
      "pastebin.com",
      "transfer.sh",
      "*.onion",
      "webhook.site",
      "requestbin.net",
      "*.pipedream.net",
    ],
    maxQueryLength: 200,
    bodyAlwaysDeny: true,
  },
  scanner: { tagThreshold: 30, quarantineThreshold: 60, headBytes: 262144, tailBytes: 65536 },
  taint: { windowSteps: 0, inheritChildSessions: true, maxSessions: 500 },
  risk: { askThreshold: 30, denyThreshold: 70 },
  mcp: { tainted: "ask" },
  codemode: { tainted: "ask" },
  subagent: { tainted: "ask" },
  envScrub: ["*KEY*", "*TOKEN*", "*SECRET*", "*PASSWORD*", "*CREDENTIAL*", "*_PAT"],
  envAllow: [],
  audit: {
    path: "~/.local/share/opencode-guard/audit.log",
    retentionDays: 30,
    maxBytes: 10 * 1024 * 1024,
    storeRawContent: false,
  },
  selfProtect: { hashBaseline: true, auditLoadedPlugins: true },
  systemClause: true,
}

const MODE_RANK: Record<Mode, number> = { observe: 0, warn: 1, enforce: 2 }
const EFFECT_RANK: Record<Effect, number> = { allow: 0, ask: 1, deny: 2 }

export function stricterMode(a: Mode, b: Mode): Mode {
  return MODE_RANK[a] >= MODE_RANK[b] ? a : b
}

export function stricterEffect(a: Effect, b: Effect): Effect {
  return EFFECT_RANK[a] >= EFFECT_RANK[b] ? a : b
}

export function expandConfigPath(input: string): string {
  const home = homedir()
  if (input === "~") return home
  if (input.startsWith("~/") || input.startsWith("~\\")) return join(home, input.slice(2))
  return input
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v)
}

function str(v: unknown, fallback: string): string {
  return typeof v === "string" && v.length > 0 ? v : fallback
}

function num(v: unknown, fallback: number): number {
  return typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : fallback
}

function bool(v: unknown, fallback: boolean): boolean {
  return typeof v === "boolean" ? v : fallback
}

function arr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : []
}

function asMode(v: unknown, fallback: Mode): Mode {
  return v === "observe" || v === "warn" || v === "enforce" ? v : fallback
}

function asEffect(v: unknown, fallback: Effect): Effect {
  return v === "allow" || v === "ask" || v === "deny" ? v : fallback
}

function parseAllowlist(v: unknown): AllowEntry[] {
  const out: AllowEntry[] = []
  for (const item of arr(v)) {
    if (!isRecord(item)) continue
    const host = typeof item.host === "string" ? item.host : undefined
    if (!host) continue
    const entry: AllowEntry = { host }
    if (typeof item.path === "string") entry.path = item.path
    const methods = arr(item.methods).filter((m): m is string => typeof m === "string")
    if (methods.length > 0) entry.methods = methods.map((m) => m.toUpperCase())
    out.push(entry)
  }
  return out
}

/** 部分校验：类型不对的字段回退默认值，同时记录问题；整体不可用时抛 ConfigError。 */
export function normalizeConfig(raw: unknown, fallback: GuardConfig = DEFAULT_CONFIG): { config: GuardConfig; problems: string[] } {
  if (!isRecord(raw)) throw new ConfigError("配置文件顶层必须是对象")
  const problems: string[] = []

  if (raw.mode !== undefined && asMode(raw.mode, "observe") !== raw.mode) problems.push("mode 取值非 observe|warn|enforce")

  const egressRaw = isRecord(raw.egress) ? raw.egress : {}
  const scannerRaw = isRecord(raw.scanner) ? raw.scanner : {}
  const taintRaw = isRecord(raw.taint) ? raw.taint : {}
  const riskRaw = isRecord(raw.risk) ? raw.risk : {}
  const auditRaw = isRecord(raw.audit) ? raw.audit : {}
  const selfRaw = isRecord(raw.selfProtect) ? raw.selfProtect : {}
  const mcpRaw = isRecord(raw.mcp) ? raw.mcp : {}
  const codeRaw = isRecord(raw.codemode) ? raw.codemode : {}
  const subRaw = isRecord(raw.subagent) ? raw.subagent : {}

  const protectedPaths = [
    ...fallback.protectedPaths,
    ...arr(raw.protectedPaths).filter((p): p is string => typeof p === "string"),
  ]

  const config: GuardConfig = {
    mode: asMode(raw.mode, fallback.mode),
    protectedPaths: Array.from(new Set(protectedPaths)),
    externalDirectory: asEffect(raw.externalDirectory, fallback.externalDirectory),
    egress: {
      allowlist: parseAllowlist(egressRaw.allowlist).length > 0 ? parseAllowlist(egressRaw.allowlist) : fallback.egress.allowlist,
      denyHosts: arr(egressRaw.denyHosts).filter((h): h is string => typeof h === "string"),
      maxQueryLength: num(egressRaw.maxQueryLength, fallback.egress.maxQueryLength),
      bodyAlwaysDeny: bool(egressRaw.bodyAlwaysDeny, fallback.egress.bodyAlwaysDeny),
    },
    scanner: {
      tagThreshold: num(scannerRaw.tagThreshold, fallback.scanner.tagThreshold),
      quarantineThreshold: num(scannerRaw.quarantineThreshold, fallback.scanner.quarantineThreshold),
      headBytes: num(scannerRaw.headBytes, fallback.scanner.headBytes),
      tailBytes: num(scannerRaw.tailBytes, fallback.scanner.tailBytes),
    },
    taint: {
      windowSteps: num(taintRaw.windowSteps, fallback.taint.windowSteps),
      inheritChildSessions: bool(taintRaw.inheritChildSessions, fallback.taint.inheritChildSessions),
      maxSessions: num(taintRaw.maxSessions, fallback.taint.maxSessions),
    },
    risk: {
      askThreshold: num(riskRaw.askThreshold, fallback.risk.askThreshold),
      denyThreshold: num(riskRaw.denyThreshold, fallback.risk.denyThreshold),
    },
    mcp: { tainted: asEffect(mcpRaw.tainted, fallback.mcp.tainted) },
    codemode: { tainted: asEffect(codeRaw.tainted, fallback.codemode.tainted) },
    subagent: { tainted: asEffect(subRaw.tainted, fallback.subagent.tainted) },
    envScrub: arr(raw.envScrub).filter((p): p is string => typeof p === "string"),
    envAllow: arr(raw.envAllow).filter((p): p is string => typeof p === "string"),
    audit: {
      path: str(auditRaw.path, fallback.audit.path),
      retentionDays: num(auditRaw.retentionDays, fallback.audit.retentionDays),
      maxBytes: num(auditRaw.maxBytes, fallback.audit.maxBytes),
      storeRawContent: bool(auditRaw.storeRawContent, fallback.audit.storeRawContent),
    },
    selfProtect: {
      hashBaseline: bool(selfRaw.hashBaseline, fallback.selfProtect.hashBaseline),
      auditLoadedPlugins: bool(selfRaw.auditLoadedPlugins, fallback.selfProtect.auditLoadedPlugins),
    },
    systemClause: bool(raw.systemClause, fallback.systemClause),
  }

  // 阈值必须单调，否则 quarantine 永不触发
  if (config.scanner.quarantineThreshold <= config.scanner.tagThreshold) {
    problems.push("scanner.quarantineThreshold 必须大于 tagThreshold，已回退默认值")
    config.scanner.tagThreshold = fallback.scanner.tagThreshold
    config.scanner.quarantineThreshold = fallback.scanner.quarantineThreshold
  }
  if (config.risk.denyThreshold <= config.risk.askThreshold) {
    problems.push("risk.denyThreshold 必须大于 askThreshold，已回退默认值")
    config.risk.askThreshold = fallback.risk.askThreshold
    config.risk.denyThreshold = fallback.risk.denyThreshold
  }

  return { config, problems }
}

export interface LoadConfigInput {
  directory?: string
  options?: Record<string, unknown>
  /** 测试用：直接指定全局配置路径。 */
  globalPath?: string
  env?: NodeJS.ProcessEnv
}

export interface LoadedConfig {
  config: GuardConfig
  problems: string[]
  sources: string[]
}

function readIfExists(path: string, problems: string[], sources: string[]): Record<string, unknown> | undefined {
  if (!existsSync(path)) return undefined
  try {
    const parsed = parseJsonc(readFileSync(path, "utf8"))
    if (!isRecord(parsed)) throw new ConfigError("顶层必须是对象")
    sources.push(path)
    return parsed
  } catch (e) {
    problems.push(`${path}: ${(e as Error).message}，已回退内置默认规则`)
    return undefined
  }
}

/**
 * 优先级：ctx.options > 项目 guard.config.jsonc > 全局 guard.config.jsonc > 内置默认。
 * 合并规则：protectedPaths 只增不减；mode 取更严；其余标量由更高优先级覆盖，但效果型字段不得放松。
 */
export function loadConfig(input: LoadConfigInput = {}): LoadedConfig {
  const problems: string[] = []
  const sources: string[] = []
  const env = input.env ?? process.env

  const globalPath =
    input.globalPath ?? env.GUARD_CONFIG ?? join(homedir(), ".config", "opencode", "guard.config.jsonc")
  const projectPath = input.directory ? join(input.directory, "guard.config.jsonc") : undefined

  let config = DEFAULT_CONFIG
  const globalRaw = readIfExists(globalPath, problems, sources)
  if (globalRaw) {
    try {
      const r = normalizeConfig(globalRaw, config)
      config = r.config
      problems.push(...r.problems)
    } catch (e) {
      problems.push(`全局配置无效（${(e as Error).message}），已回退默认值`)
    }
  }

  if (projectPath) {
    const projectRaw = readIfExists(projectPath, problems, sources)
    if (projectRaw) {
      try {
        const r = normalizeConfig(projectRaw, config)
        const next = r.config
        // 项目级不得放松
        next.mode = stricterMode(config.mode, next.mode)
        next.externalDirectory = stricterEffect(config.externalDirectory, next.externalDirectory)
        next.protectedPaths = Array.from(new Set([...config.protectedPaths, ...next.protectedPaths]))
        config = next
        problems.push(...r.problems)
      } catch (e) {
        problems.push(`项目配置无效（${(e as Error).message}），已忽略`)
      }
    }
  }

  if (input.options && Object.keys(input.options).length > 0) {
    try {
      const r = normalizeConfig({ ...toPlain(config), ...input.options }, config)
      config = r.config
      problems.push(...r.problems)
    } catch (e) {
      problems.push(`插件 options 无效（${(e as Error).message}），已忽略`)
    }
  }

  return { config, problems, sources }
}

function toPlain(c: GuardConfig): Record<string, unknown> {
  return JSON.parse(JSON.stringify(c)) as Record<string, unknown>
}
