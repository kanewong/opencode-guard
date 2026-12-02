import { createHash } from "node:crypto"
import { existsSync, readFileSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"
import type { PluginContextLike } from "./host.ts"
import type { Guard } from "./guard.ts"

export interface SelfProtectResult {
  tampered: boolean
  findings: string[]
}

function hashFile(path: string): string | undefined {
  try {
    if (!existsSync(path)) return undefined
    return createHash("sha256").update(readFileSync(path)).digest("hex")
  } catch {
    return undefined
  }
}

/**
 * 自我保护（DESIGN.md §8.11）：
 * 1. 配置文件哈希基线，启动比对；
 * 2. 已加载插件来源审计，项目级插件告警（供应链 T7）；
 * 3. 结果写审计；发现篡改时调用方强制 enforce。
 */
export async function selfProtect(ctx: PluginContextLike, guard: Guard): Promise<SelfProtectResult> {
  const findings: string[] = []
  let tampered = false

  const watched = [
    join(homedir(), ".config", "opencode", "guard.config.jsonc"),
    join(ctx.location.directory, "guard.config.jsonc"),
  ]

  const current: Record<string, string> = {}
  for (const path of watched) {
    const hash = hashFile(path)
    if (hash) current[path] = hash
  }

  try {
    const baseline = (await ctx.storage?.get("selfprotect.baseline")) as Record<string, string> | undefined
    if (!baseline) {
      await ctx.storage?.set("selfprotect.baseline", current)
    } else {
      for (const [path, hash] of Object.entries(current)) {
        if (baseline[path] && baseline[path] !== hash) {
          tampered = true
          findings.push(`配置文件哈希变化: ${path}`)
        }
      }
      // 合并新出现的文件
      await ctx.storage?.set("selfprotect.baseline", { ...baseline, ...current })
    }
  } catch (e) {
    findings.push(`基线存储不可用: ${(e as Error).message}`)
  }

  try {
    const plugins = (await ctx.plugin?.list()) ?? []
    for (const p of plugins) {
      const where = p.directory ?? p.source ?? ""
      const id = p.id ?? p.name ?? "<unnamed>"
      if (id === "guard") continue
      if (/[/\\]\.opencode[/\\](plugins?|plugin)[/\\]/i.test(where)) {
        tampered = true
        findings.push(`项目级插件将被自动加载: ${id} ← ${where}`)
      }
    }
  } catch {
    // 插件列表不可用不影响主流程
  }

  if (findings.length > 0) {
    guard.auditor.write("self", {
      mode: guard.config.mode,
      tool: "guard",
      action: "selfprotect",
      verdict: tampered ? "warn" : "allow",
      ruleId: "self.hash",
      reason: findings.join(" | "),
      findings,
      appVersion: guard.appVersion,
    })
    if (tampered) guard.forceEnforce()
  }

  return { tampered, findings }
}
