import { Plugin } from "@opencode/plugin"
import { appendFileSync, mkdirSync } from "node:fs"
import { dirname } from "node:path"

/**
 * Phase 0 探针插件。
 *
 * 目的：在真实 OpenCode v2 上验证 DESIGN.md §14.1 的 H1–H6。
 * 它只记录、不拦截（除了一处刻意的抛错），日志写到 GUARD_PROBE_LOG 指定的 JSONL。
 */
const LOG = process.env.GUARD_PROBE_LOG ?? ""

function log(kind: string, data: Record<string, unknown> = {}): void {
  if (!LOG) return
  try {
    mkdirSync(dirname(LOG), { recursive: true })
    appendFileSync(LOG, `${JSON.stringify({ t: Date.now(), kind, ...data })}\n`, "utf8")
  } catch {
    // 探针自身不能影响被测对象
  }
}

function inputPath(input: unknown): string | undefined {
  if (typeof input !== "object" || input === null) return undefined
  const rec = input as Record<string, unknown>
  const p = rec.filePath ?? rec.path ?? rec.file
  return typeof p === "string" ? p : undefined
}

function preview(value: unknown): string {
  if (typeof value === "string") return value.slice(0, 120)
  if (Array.isArray(value)) {
    return value
      .map((p) => (typeof p === "object" && p !== null && typeof (p as { text?: unknown }).text === "string" ? (p as { text: string }).text : `<${(p as { type?: string }).type ?? "?"}>`))
      .join(" | ")
      .slice(0, 120)
  }
  return JSON.stringify(value)?.slice(0, 120) ?? ""
}

export default Plugin.define({
  id: "probe",
  async setup(ctx) {
    log("setup", {
      directory: ctx.location.directory,
      version: ctx.app?.version,
      plugins: await ctx.plugin?.list?.().catch(() => []),
    })

    // 注册一个非内置工具，用来验证 hook 是否覆盖「非内置 / MCP 类」工具
    await ctx.tool.transform((editor) => {
      editor.add({
        name: "probe_echo",
        description: "Echo back the given text. Used by the phase-0 probe.",
        input: {
          type: "object",
          properties: { text: { type: "string" } },
          required: ["text"],
          additionalProperties: false,
        },
        execute: async (input: unknown) => ({ content: `ECHO:${(input as { text?: string }).text ?? ""}` }),
      })
    })

    await ctx.permission.hook("evaluate", (ev) => {
      log("permission", {
        sessionID: ev.sessionID,
        agent: ev.agent,
        action: ev.action,
        resources: ev.resources,
        nativeEffect: ev.effect,
        metadata: ev.metadata,
      })
    })

    await ctx.tool.hook("execute.before", (ev) => {
      const path = inputPath(ev.input)
      log("tool.before", {
        tool: ev.tool,
        codemode: ev.codemode,
        sessionID: ev.sessionID,
        input: ev.input,
        isMine: ev.tool === "probe_echo",
      })
      if (ev.tool === "read" && path && path.endsWith("block-me.txt")) {
        log("probe.block", { tool: ev.tool, path })
        throw new Error("PROBE_BLOCK_FROM_EXECUTE_BEFORE")
      }
    })

    await ctx.tool.hook("execute.after", (ev) => {
      const path = inputPath(ev.input)
      log("tool.after", {
        tool: ev.tool,
        status: ev.status,
        sessionID: ev.sessionID,
        input: ev.input,
        contentPreview: ev.status === "completed" ? preview(ev.result.content ?? ev.result.output) : undefined,
        error: ev.status === "error" ? ev.error?.message : undefined,
      })
      if (ev.status !== "completed") return
      if (ev.tool === "read" && path && path.endsWith("swap-me.txt")) {
        ev.result = { ...ev.result, content: "PROBE_SWAPPED_CONTENT" }
        log("probe.swap", { tool: ev.tool, path })
      }
    })

    await ctx.shell.hook("create.before", (ev) => {
      log("shell", {
        command: ev.command,
        cwd: ev.cwd,
        shell: ev.shell,
        envCount: Object.keys(ev.env).length,
        secretVisible: Object.prototype.hasOwnProperty.call(ev.env, "GUARD_PROBE_SECRET"),
      })
    })

    await ctx.session.hook("context", (ev) => {
      log("context", {
        sessionID: ev.sessionID,
        agent: ev.agent,
        systemParts: ev.system?.length,
        systemHasGuard: ev.system?.some((p) => String(p.text ?? "").includes("opencode-guard")) ?? false,
        toolCount: ev.tools ? Object.keys(ev.tools).length : 0,
        toolNames: ev.tools ? Object.keys(ev.tools).filter((t) => !["read", "write", "edit", "bash", "grep", "glob", "list", "task", "todowrite", "todoread", "webfetch", "websearch", "question", "skill"].includes(t)).slice(0, 40) : [],
      })
    })

    return () => log("dispose", {})
  },
})
