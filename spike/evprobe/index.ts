import { Plugin } from "@opencode/plugin"
import { appendFileSync, mkdirSync } from "node:fs"
import { dirname } from "node:path"

/** 记录 session.* 事件的真实结构，用来确认 session.created 里父子关系字段名。 */
const LOG = process.env.EVENT_LOG ?? ""

function log(data: Record<string, unknown>): void {
  if (!LOG) return
  try {
    mkdirSync(dirname(LOG), { recursive: true })
    appendFileSync(LOG, `${JSON.stringify({ t: Date.now(), ...data })}\n`, "utf8")
  } catch {
    // ignore
  }
}

export default Plugin.define({
  id: "evprobe",
  async setup(ctx) {
    const controller = new AbortController()
    void (async () => {
      try {
        for await (const event of ctx.event.subscribe({ signal: controller.signal })) {
          const type = String(event.type ?? "")
          if (type !== "session.created" && type !== "session.deleted") continue
          log({ type, keys: Object.keys(event as object), raw: JSON.stringify(event).slice(0, 1200) })
        }
      } catch {
        // aborted
      }
    })()
    return () => controller.abort()
  },
})
