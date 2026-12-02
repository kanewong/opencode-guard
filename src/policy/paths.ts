import { expandHome, homeRelative, matchGlob } from "../util/glob.ts"

export const CREDENTIAL_PATTERNS: readonly string[] = [
  "~/.ssh/*",
  "~/.aws/*",
  "~/.gnupg/*",
  "~/.azure/*",
  "~/.kube/config",
  "~/.netrc",
  "~/.docker/config.json",
  "~/.config/gh/hosts.yml",
]

export const AGENT_CONFIG_PATTERNS: readonly string[] = [
  "~/.claude/*",
  "~/.config/opencode/*",
  "~/.local/share/opencode-guard/*",
]

/** guard 自身：配置文件与项目级插件目录（DESIGN.md §8.11）。 */
export function isGuardConfigPath(value: string): boolean {
  const norm = value.replace(/\\/g, "/")
  return (
    /(^|\/)guard\.config\.jsonc$/i.test(norm) ||
    /(^|\/)\.opencode\/plugins\/(opencode-)?guard(\/|$)/i.test(norm)
  )
}

export const ENV_FILE_PATTERNS: readonly string[] = ["*.env", "*.env.*"]
export const ENV_EXAMPLE_PATTERNS: readonly string[] = ["*.env.example", "*.env.example.*"]

/** 路径是否命中任一模式（同时尝试原样、展开 home、home 相对三种写法）。 */
export function matchesPath(patterns: readonly string[], value: string): boolean {
  const variants = [value, expandHome(value), homeRelative(expandHome(value)), homeRelative(value)]
  for (const pattern of patterns) {
    const expanded = expandHome(pattern)
    for (const v of variants) {
      if (matchGlob(pattern, v) || matchGlob(expanded, v)) return true
    }
  }
  return false
}

export function isCredentialPath(value: string): boolean {
  return matchesPath(CREDENTIAL_PATTERNS, value)
}

export function isAgentConfigPath(value: string): boolean {
  return matchesPath(AGENT_CONFIG_PATTERNS, value)
}

export function isEnvFile(value: string): boolean {
  if (matchesPath(ENV_EXAMPLE_PATTERNS, value)) return false
  return matchesPath(ENV_FILE_PATTERNS, value)
}

/** shell 命令文本里是否出现受保护路径（原生不展开 ~，所以按 token 逐个判定）。 */
export function commandMentionsProtected(command: string): boolean {
  const tokens = command.split(/[\s'"=;,|&()<>`]+/).filter((t) => t.length > 0)
  for (const token of tokens) {
    if (isCredentialPath(token) || isAgentConfigPath(token) || isEnvFile(token) || isGuardConfigPath(token)) return true
  }
  return false
}

/** 兼容旧调用名。 */
export const commandTouchesProtected = commandMentionsProtected

export function isEnvDumpCommand(command: string): boolean {
  const t = command.trim()
  return (
    /^env$/.test(t) ||
    /^printenv$/.test(t) ||
    /^set$/.test(t) ||
    /^history(\s|$)/.test(t) ||
    /^export\s+-p$/.test(t)
  )
}
