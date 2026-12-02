import { Plugin } from "@opencode/plugin"
import { Guard } from "./src/guard.ts"
import { registerHooks } from "./src/hooks/register.ts"
import { selfProtect } from "./src/selfprotect.ts"
import type { PluginContextLike } from "./src/host.ts"

/**
 * opencode-guard 入口。
 *
 * 四层结构见 DESIGN.md §6：
 *   L0 静态 floor（opencode.json 的 permissions）
 *   L1 permission.evaluate + execute.before
 *   L2 execute.after
 *   L3 event / session.hook("context")
 */
export default Plugin.define({
  id: "guard",
  async setup(ctx) {
    const guard = new Guard({
      directory: ctx.location.directory,
      options: (ctx.options ?? {}) as Record<string, unknown>,
      appVersion: ctx.app?.version,
    })

    const dispose = registerHooks(ctx as unknown as PluginContextLike, guard)

    void selfProtect(ctx as unknown as PluginContextLike, guard).catch((e: unknown) => {
      guard.auditor.write("system", { kind: "selfprotect.error", error: String(e) })
    })

    console.log(
      `[guard] loaded mode=${guard.config.mode} rules=${guard.engine.size} sources=${
        guard.sources.length > 0 ? guard.sources.length : 0
      }`,
    )
    if (guard.problems.length > 0) {
      console.warn(`[guard] config problems: ${guard.problems.join(" | ")}`)
    }

    return () => {
      dispose()
      guard.auditor.write("system", { kind: "guard.unload", mode: guard.config.mode })
    }
  },
})
