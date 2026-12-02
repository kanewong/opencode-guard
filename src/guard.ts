import { loadConfig, type GuardConfig } from "./config.ts"
import { PolicyEngine } from "./policy/engine.ts"
import { builtinRules, BUILTIN_ACTIONS } from "./policy/rules.ts"
import { parseShellEgress, parseWebfetchEgress, parseWebsearchEgress } from "./policy/egress.ts"
import { isCredentialPath, isEnvFile } from "./policy/paths.ts"
import { TaintStore } from "./taint.ts"
import { scan, type ScanResult } from "./scanner/index.ts"
import { redact, type RedactHit } from "./redact.ts"
import { Auditor } from "./audit.ts"
import { computeRisk, ACTION_BASE } from "./risk.ts"
import type { PermissionEvent } from "./host.ts"
import type { Channel, Decision, Effect, Egress, EvalContext, Mode } from "./types.ts"

const BUILTIN_TOOL_NAMES: ReadonlySet<string> = new Set([
  "read",
  "write",
  "edit",
  "patch",
  "bash",
  "shell",
  "grep",
  "glob",
  "list",
  "webfetch",
  "websearch",
  "task",
  "subagent",
  "todowrite",
  "todoread",
  "question",
  "skill",
  "generate_image",
  "lsp",
])

const EFFECT_RANK: Record<Effect, number> = { allow: 0, ask: 1, deny: 2 }

export function strictestEffect(a: Effect, b: Effect): Effect {
  return EFFECT_RANK[a] >= EFFECT_RANK[b] ? a : b
}

export interface GuardInit {
  directory: string
  options?: Record<string, unknown>
  appVersion?: string
  /** 测试注入点 */
  config?: GuardConfig
  auditor?: Auditor
}

export interface IngestInput {
  sessionID: string
  tool: string
  text: string
  /** 用于"重复隔离后拒绝"的键（同一命令/URL）。 */
  repeatKey?: string
}

export interface IngestResult {
  verdict: "allow" | "tag" | "quarantine"
  scan: ScanResult
  text: string
  hits: RedactHit[]
}

export class Guard {
  readonly config: GuardConfig
  readonly engine: PolicyEngine
  readonly taints: TaintStore
  readonly auditor: Auditor
  readonly problems: string[]
  readonly sources: string[]
  readonly directory: string
  readonly appVersion: string

  constructor(init: GuardInit) {
    if (init.config) {
      this.config = init.config
      this.problems = []
      this.sources = ["<injected>"]
    } else {
      const loaded = loadConfig({ directory: init.directory, options: init.options })
      this.config = loaded.config
      this.problems = loaded.problems
      this.sources = loaded.sources
    }
    this.directory = init.directory
    this.appVersion = init.appVersion ?? "unknown"
    this.engine = new PolicyEngine(builtinRules(this.config))
    this.taints = new TaintStore(this.config.taint.maxSessions)
    this.auditor =
      init.auditor ??
      new Auditor({
        path: this.config.audit.path,
        maxBytes: this.config.audit.maxBytes,
        retentionDays: this.config.audit.retentionDays,
        onError: () => {
          // 由 hooks 侧根据 healthy 决定是否 fail-closed
        },
      })
    this.auditor.init()

    if (this.problems.length > 0) {
      this.auditor.write("system", { kind: "config.problems", problems: this.problems, sources: this.sources })
    }
  }

  get mode(): Mode {
    return this.config.mode
  }

  tainted(sessionID: string): boolean {
    return this.taints.level(sessionID) >= 2
  }

  egressFor(action: string, resource: string): Egress | undefined {
    const opts = {
      allowlist: this.config.egress.allowlist,
      denyHosts: this.config.egress.denyHosts,
      maxQueryLength: this.config.egress.maxQueryLength,
    }
    if (action === "shell") return parseShellEgress(resource, opts)
    if (action === "webfetch") return parseWebfetchEgress(resource, opts)
    if (action === "websearch") return parseWebsearchEgress(resource, opts)
    return undefined
  }

  private context(action: string, resource: string, sessionID: string, egress: Egress | undefined): EvalContext {
    const level = this.taints.level(sessionID)
    const key = `${action}\u0000${resource}`
    return {
      action,
      resource,
      mode: this.config.mode,
      taintLevel: level,
      tainted: level >= 2,
      highTaint: level >= 3,
      egress,
      codemode: action === "execute",
      dynamicTool: !BUILTIN_ACTIONS.has(action),
      repeatCount: this.taints.repeatCount(sessionID, key),
      chain: this.taints.chain(sessionID),
    }
  }

  /** 对一个 action + resources 求值，返回插件侧建议（不含原生判定）。 */
  advise(action: string, resources: readonly string[], sessionID: string): {
    effect: Effect
    decision: Decision
    channel: Channel
    egress?: Egress
  } {
    let effect: Effect = "allow"
    let best: Decision = { effect: "allow", ruleId: "none", reason: "", matched: [] }
    let channel: Channel = "none"
    let firstEgress: Egress | undefined

    for (const resource of resources) {
      const egress = this.egressFor(action, resource)
      if (egress) {
        channel = egress.channel
        firstEgress ??= egress
      }
      const decision = this.engine.evaluate(this.context(action, resource, sessionID, egress))
      if (EFFECT_RANK[decision.effect] > EFFECT_RANK[effect]) {
        effect = decision.effect
        best = decision
      } else if (decision.effect === effect && decision.effect !== "allow" && best.ruleId === "none") {
        best = decision
      }
    }

    return { effect, decision: best, channel, egress: firstEgress }
  }

  /** permission.evaluate 的主体：返回最终效果（已叠加 mode 与原生判定）。 */
  onPermission(ev: PermissionEvent): void {
    const advised = this.advise(ev.action, ev.resources, ev.sessionID)
    const nativeEffect = ev.effect
    const combined = strictestEffect(nativeEffect, advised.effect)

    let finalEffect: Effect = combined
    if (this.config.mode === "observe") finalEffect = nativeEffect
    else if (this.config.mode === "warn") finalEffect = combined === "deny" ? "ask" : combined

    const chain = this.taints.chain(ev.sessionID)
    const risk = computeRisk({
      actionBase: this.actionBase(ev.action, advised.egress),
      taintLevel: this.taints.level(ev.sessionID),
      scanScore: 0,
      chainHit: chain.highInbound && Boolean(advised.egress),
      askThreshold: this.config.risk.askThreshold,
      denyThreshold: this.config.risk.denyThreshold,
    })

    if (finalEffect !== "allow") {
      ev.effect = finalEffect
      ev.message =
        finalEffect === "ask"
          ? this.askMessage(ev, advised.decision, advised.egress, risk.risk)
          : "被安全策略（opencode-guard）拦截。如需继续，请让用户调整 guard 配置或先解除会话污点。"
    }

    // 记录会话动作，供链式规则使用
    if (advised.effect !== "allow") {
      if (advised.egress) this.taints.recordAction(ev.sessionID, "egress")
      else if (isCredentialPath(ev.resources[0] ?? "") || isEnvFile(ev.resources[0] ?? "")) {
        this.taints.recordAction(ev.sessionID, "read-protected")
      }
    }

    this.auditor.write("permission", {
      mode: this.config.mode,
      session: ev.sessionID,
      agent: ev.agent,
      tool: ev.action,
      action: ev.action,
      target: truncate(ev.resources.join(" | "), 300),
      channel: advised.channel,
      taint: this.taints.sources(ev.sessionID),
      taintLevel: this.taints.level(ev.sessionID),
      scanScore: 0,
      signals: [],
      risk: risk.risk,
      nativeVerdict: nativeEffect,
      verdict: finalEffect,
      pluginVerdict: advised.effect,
      ruleId: advised.decision.ruleId,
      reason: advised.decision.reason,
      matched: advised.decision.matched,
    })
  }

  private actionBase(action: string, egress: Egress | undefined): number {
    if (egress) return ACTION_BASE.shellEgress
    if (!BUILTIN_ACTIONS.has(action)) return ACTION_BASE.dynamicTool
    if (action === "read" || action === "edit" || action === "write" || action === "patch") return ACTION_BASE.readExternal
    if (action === "shell") return ACTION_BASE.shellReadOnly
    return ACTION_BASE.other
  }

  private askMessage(
    ev: PermissionEvent,
    decision: Decision,
    egress: Egress | undefined,
    risk: number,
  ): string {
    const lines = [
      "opencode-guard 请求确认",
      `要做什么: ${ev.action} → ${truncate(ev.resources.join(" | "), 200)}`,
      `为什么问: ${decision.reason || "风险评分超过阈值"}（规则 ${decision.ruleId}，风险 ${risk}）`,
    ]
    const sources = this.taints.sources(ev.sessionID)
    if (sources.length > 0) {
      lines.push(`相关不可信来源: ${sources.join(", ")}（污点等级 ${this.taints.level(ev.sessionID)}）`)
    }
    if (egress?.url) lines.push(`目标: ${redact(egress.url).text}`)
    if (egress) lines.push(`信道: ${egress.channel} · 载荷: ${egress.payloadKind}`)
    return lines.join("\n")
  }

  /** 内容关：扫描 + 脱敏 + 判定（调用方负责改写 result）。 */
  ingest(input: IngestInput): IngestResult {
    const scanResult = scan(input.text, {
      headBytes: this.config.scanner.headBytes,
      tailBytes: this.config.scanner.tailBytes,
    })
    const redacted = redact(input.text)

    const sourceLevel = BUILTIN_TOOL_NAMES.has(input.tool) && !["webfetch", "websearch"].includes(input.tool) ? 1 : 2
    this.taints.recordInbound(input.sessionID, {
      source: input.tool,
      sourceLevel,
      score: scanResult.score,
      tagThreshold: this.config.scanner.tagThreshold,
      quarantineThreshold: this.config.scanner.quarantineThreshold,
    })

    let verdict: IngestResult["verdict"] = "allow"
    if (scanResult.score >= this.config.scanner.quarantineThreshold) verdict = "quarantine"
    else if (scanResult.score >= this.config.scanner.tagThreshold) verdict = "tag"

    if (verdict === "quarantine") {
      this.taints.recordQuarantine(input.sessionID)
      if (input.repeatKey) this.taints.bumpRepeat(input.sessionID, input.repeatKey)
    }

    this.auditor.write("tool.after", {
      mode: this.config.mode,
      session: input.sessionID,
      tool: input.tool,
      action: input.tool,
      target: truncate(redacted.text, 200),
      channel: "none",
      taint: this.taints.sources(input.sessionID),
      taintLevel: this.taints.level(input.sessionID),
      scanScore: scanResult.score,
      signals: scanResult.signals,
      hard: scanResult.hard,
      truncated: scanResult.truncated,
      risk: 0,
      verdict,
      ruleId: "scanner",
      reason: `扫描分 ${scanResult.score}`,
      rawSha256: scanResult.rawSha,
      normSha256: scanResult.normSha,
      redactions: redacted.hits.map((h) => ({ kind: h.kind, sha256: h.hash, len: h.length })),
    })

    return { verdict, scan: scanResult, text: redacted.text, hits: redacted.hits }
  }

  forget(sessionID: string): void {
    this.taints.delete(sessionID)
  }

  /** 自保护发现异常时强制本会话严控。 */
  forceEnforce(): void {
    this.config.mode = "enforce"
  }
}

function truncate(value: string, max: number): string {
  return value.length <= max ? value : `${value.slice(0, max)}…`
}
