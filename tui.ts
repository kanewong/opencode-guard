import { Plugin } from "@opencode/plugin/tui"

/**
 * TUI 部件：把 guard 触发的权限询问显示成 toast。
 *
 * 只订阅宿主已有的 `permission.asked` 事件，不引入 JSX / Solid，
 * 因此即使 TUI 版本变化，最坏情况也只是这个 toast 不显示，不影响服务端拦截。
 */
export default Plugin.define({
  id: "guard.tui",
  setup(context) {
    const stop = context.data.on("permission.asked", (event) => {
      const data = (event?.data ?? {}) as { id?: string; action?: string; resources?: readonly string[] }
      const target = Array.isArray(data.resources) && data.resources.length > 0 ? data.resources[0] : data.action
      context.ui.toast.show({
        title: "opencode-guard",
        message: target ? `需要确认: ${truncate(String(target), 80)}` : "有操作需要确认（守卫已评估）",
        variant: "warning",
        duration: 6000,
      })
    })
    return () => stop()
  },
})

function truncate(value: string, max: number): string {
  return value.length <= max ? value : `${value.slice(0, max)}…`
}
