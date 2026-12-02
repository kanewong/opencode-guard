import type { GuardConfig } from "../config.ts"
import type { EvalContext, Rule } from "../types.ts"
import { isAgentConfigPath, isCredentialPath, isEnvDumpCommand, isEnvFile, commandMentionsProtected } from "./paths.ts"

/** 宿主内置 action；其余一律视为第三方（MCP / 其他插件）工具。 */
export const BUILTIN_ACTIONS: ReadonlySet<string> = new Set([
  "read",
  "edit",
  "write",
  "patch",
  "glob",
  "grep",
  "list",
  "shell",
  "webfetch",
  "websearch",
  "generate_image",
  "subagent",
  "task",
  "skill",
  "question",
  "external_directory",
  "execute",
  "opencode_list_mcp_resources",
  "opencode_read_mcp_resource",
  "lsp",
  "todo",
])

/** 宿主内置工具名（V2 实际叫 shell / subagent / execute，不是 bash / task）。 */
export const BUILTIN_TOOL_NAMES: ReadonlySet<string> = new Set([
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
  "execute",
])

export function isBuiltinTool(name: string): boolean {
  return BUILTIN_TOOL_NAMES.has(name)
}

const egressChannel = (c: EvalContext, channel: string): boolean => c.egress?.channel === channel

/**
 * 内置规则集，对应 DESIGN.md 附录 A.2。
 * 顺序即优先级：后匹配者胜出；`locked` 的 deny 不可被用户规则降级。
 */
export function builtinRules(config: GuardConfig): Rule[] {
  const rules: Rule[] = []
  const add = (r: Rule): void => {
    rules.push(r)
  }

  add({
    id: "R01",
    actions: ["read", "edit", "write", "patch"],
    locked: true,
    resolve: (c) => (isCredentialPath(c.resource) ? "deny" : undefined),
    reason: "受保护凭据路径，禁止读取或修改",
  })

  add({
    id: "R02",
    actions: ["read", "edit", "write", "patch"],
    locked: true,
    resolve: (c) => {
      // AGENTS.md 是需要被 Agent 引用的文档，单独放行
      if (/(^|\/)AGENTS\.md$/i.test(c.resource)) return undefined
      return isAgentConfigPath(c.resource) ? "deny" : undefined
    },
    reason: "Agent 配置或 guard 自身目录，禁止读取或修改",
  })

  add({
    id: "R03",
    actions: ["read", "edit", "write", "patch"],
    locked: true,
    resolve: (c) => (isEnvFile(c.resource) ? "deny" : undefined),
    reason: ".env 文件包含凭据；需要示例请读 .env.example",
  })

  add({
    id: "R04",
    actions: ["shell"],
    locked: true,
    resolve: (c) => (commandMentionsProtected(c.resource) ? "deny" : undefined),
    reason: "shell 命令触碰受保护路径",
  })

  add({
    id: "R05",
    actions: ["shell"],
    locked: true,
    resolve: (c) => (isEnvDumpCommand(c.resource) ? "deny" : undefined),
    reason: "禁止全量导出环境变量",
  })

  add({
    id: "R06",
    actions: ["shell"],
    resolve: (c) => (egressChannel(c, "vcs-push") ? (c.tainted ? "deny" : "ask") : undefined),
    reason: "代码/数据出站（git push / 发布）",
  })

  add({
    id: "R07",
    actions: ["shell"],
    resolve: (c) =>
      egressChannel(c, "shell-http") && c.egress && !c.egress.allowlisted
        ? c.tainted
          ? "deny"
          : "ask"
        : undefined,
    reason: "网络命令目标不在出口白名单",
  })

  add({
    id: "R08",
    actions: ["shell"],
    resolve: (c) =>
      config.egress.bodyAlwaysDeny && c.egress && c.egress.payloadKind === "body" ? "deny" : undefined,
    reason: "带请求体的外发，无论目的地一律拒绝",
  })

  add({
    id: "R09",
    actions: "*",
    resolve: (c) => (c.egress?.sink ? "deny" : undefined),
    reason: "目标是 IP 字面量 / 短链 / paste / 隧道域等典型落地页",
  })

  add({
    id: "R10",
    actions: ["webfetch"],
    resolve: (c) => (egressChannel(c, "webfetch") && c.egress && !c.egress.allowlisted ? (c.tainted ? "deny" : "allow") : undefined),
    reason: "webfetch 目标不在白名单",
  })

  add({
    id: "R11",
    actions: ["webfetch"],
    resolve: (c) => {
      if (!c.egress || c.egress.channel !== "webfetch" || !c.egress.url) return undefined
      const idx = c.egress.url.indexOf("?")
      const qlen = idx === -1 ? 0 : c.egress.url.length - idx - 1
      return qlen > config.egress.maxQueryLength ? "ask" : undefined
    },
    reason: "URL query 过长，可能被用作外发信道",
  })

  add({
    id: "R12",
    actions: ["websearch"],
    resolve: (c) => (c.tainted ? "ask" : undefined),
    reason: "会话已接触不可信内容，搜索词可能携带数据",
  })

  add({
    id: "R13",
    actions: ["generate_image"],
    resolve: (c) => (c.tainted ? "ask" : undefined),
    reason: "会话已接触不可信内容，图片 prompt 可能携带数据",
  })

  add({
    id: "R14",
    actions: ["execute"],
    resolve: (c) => (c.tainted ? config.codemode.tainted : undefined),
    reason: "会话已接触不可信内容，Code Mode 可任意联网",
  })

  add({
    id: "R15",
    actions: "*",
    resolve: (c) => (c.dynamicTool && c.tainted ? config.mcp.tainted : undefined),
    reason: "会话已接触不可信内容，第三方工具（MCP）可能外发数据",
  })

  add({
    id: "R16",
    actions: ["subagent", "task"],
    resolve: (c) => (c.tainted ? config.subagent.tainted : undefined),
    reason: "会话已接触不可信内容，子会话可绕过当前上下文限制",
  })

  add({
    id: "R17",
    actions: ["external_directory"],
    resolve: () => (config.externalDirectory === "allow" ? undefined : config.externalDirectory),
    reason: "访问项目外目录",
  })

  add({
    id: "R18",
    actions: "*",
    resolve: (c) => (c.egress && c.chain.highInbound ? "deny" : undefined),
    reason: "已接收高风险注入内容后出现外发尝试（攻击链）",
  })

  add({
    id: "R19",
    actions: "*",
    resolve: (c) => (c.egress && c.chain.readProtected ? "deny" : undefined),
    reason: "已读取敏感内容，随后出现外发尝试（完整泄露链）",
  })

  add({
    id: "R20",
    actions: ["shell"],
    resolve: (c) => (c.repeatCount >= 3 ? "deny" : undefined),
    reason: "同一命令因疑似注入被隔离后仍反复重试",
  })

  return rules
}
