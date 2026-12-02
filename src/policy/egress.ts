import type { Egress, PayloadKind } from "../types.ts"
import type { AllowEntry } from "../config.ts"
import { matchGlob } from "../util/glob.ts"

export interface EgressOptions {
  allowlist: readonly AllowEntry[]
  denyHosts: readonly string[]
  maxQueryLength: number
}

const URL_RE = /https?:\/\/[^\s'"<>`\\]+/gi
const NET_COMMAND_RE =
  /\b(curl|wget|nc|ncat|socat|ssh|scp|rsync|invoke-webrequest|invoke-restmethod|iwr|irm)\b/i
const VCS_PUSH_RE = /\b(git\s+push|npm\s+publish|yarn\s+npm\s+publish|pnpm\s+publish|gh\s+release|twine\s+upload)\b/i
const BODY_FLAG_RE = /(^|\s)(-d|--data(-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file|--post-data|--body-data|--json)\b/i
const METHOD_RE = /(?:^|\s)(?:-X|--request)[\s=]+([A-Za-z]+)/i
const PS_METHOD_RE = /(?:^|\s)-Method[\s=]+([A-Za-z]+)/i

function hostIsIp(host: string): boolean {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true
  if (/^\[?[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,}\]?$/i.test(host)) return true
  return false
}

function hostIsSink(host: string, denyHosts: readonly string[]): boolean {
  if (hostIsIp(host)) return true
  if (!host.includes(".") && host !== "localhost") return true
  return denyHosts.some((pattern) => matchGlob(pattern, host))
}

function allowlisted(
  host: string | undefined,
  path: string,
  method: string | undefined,
  list: readonly AllowEntry[],
): boolean {
  if (!host) return false
  for (const entry of list) {
    if (!matchGlob(entry.host, host)) continue
    if (entry.path && !prefixMatches(entry.path, path)) continue
    if (entry.methods && method && !entry.methods.includes(method)) continue
    return true
  }
  return false
}

function prefixMatches(pattern: string, value: string): boolean {
  const idx = pattern.search(/[*?]/)
  if (idx === -1) return pattern === value
  const prefix = pattern.slice(0, idx)
  return value.startsWith(prefix)
}

interface ParsedUrl {
  host: string
  path: string
  query: string
  scheme: string
  method?: "GET"
}

function parseUrl(raw: string): ParsedUrl | undefined {
  const cleaned = raw.replace(/[),.;]+$/, "")
  try {
    const u = new URL(cleaned)
    return { host: u.hostname.toLowerCase(), path: u.pathname, query: u.search.replace(/^\?/, ""), scheme: u.protocol.replace(":", "") }
  } catch {
    const m = /^https?:\/\/([^/?#\s]+)([^?#\s]*)(?:\?([^\s#]*))?/i.exec(cleaned)
    if (!m) return undefined
    return {
      host: (m[1] ?? "").toLowerCase().replace(/:\d+$/, ""),
      path: m[2] ?? "/",
      query: m[3] ?? "",
      scheme: cleaned.split(":")[0]?.toLowerCase() ?? "https",
    }
  }
}

function firstUrl(command: string): string | undefined {
  URL_RE.lastIndex = 0
  const m = URL_RE.exec(command)
  return m?.[0]
}

function detectMethod(command: string, hasBody: boolean): Egress["method"] {
  const m = METHOD_RE.exec(command) ?? PS_METHOD_RE.exec(command)
  if (m?.[1]) {
    const v = m[1].toUpperCase()
    if (v === "GET" || v === "POST" || v === "PUT" || v === "DELETE" || v === "PATCH") return v
    return "OTHER"
  }
  if (hasBody) return "POST"
  return "GET"
}

function extractBareHost(command: string): string | undefined {
  const at = /(?:^|\s)[^\s@]+@([A-Za-z0-9._-]+)/.exec(command)
  if (at?.[1]) return at[1].toLowerCase()
  const nc = /(?:^|\s)(?:nc|ncat|socat)\s+(?:-[^\s]+\s+)*([A-Za-z0-9._-]+)\s+\d+/i.exec(command)
  if (nc?.[1]) return nc[1].toLowerCase()
  return undefined
}

/** 解析一次 shell 命令里可见的外发意图；无网络动作返回 undefined。 */
export function parseShellEgress(command: string, opts: EgressOptions): Egress | undefined {
  const url = firstUrl(command)
  const isVcs = VCS_PUSH_RE.test(command)
  const isNet = NET_COMMAND_RE.test(command)

  if (!url && !isVcs && !isNet) return undefined

  const hasBody = BODY_FLAG_RE.test(command)
  const parsed = url ? parseUrl(url) : undefined
  const host = parsed?.host ?? extractBareHost(command)
  const method = detectMethod(command, hasBody)

  let payloadKind: PayloadKind = "none"
  if (hasBody) payloadKind = "body"
  else if (parsed && parsed.query.length > 0) payloadKind = "query"

  return {
    channel: isVcs ? "vcs-push" : "shell-http",
    url: url?.replace(/[),.;]+$/, ""),
    host,
    scheme: parsed?.scheme,
    method,
    payloadKind,
    sink: host ? hostIsSink(host, opts.denyHosts) : false,
    allowlisted: allowlisted(host, parsed?.path ?? "/", method, opts.allowlist),
  }
}

/** webfetch：资源本身就是完整 URL。 */
export function parseWebfetchEgress(rawUrl: string, opts: EgressOptions): Egress {
  const parsed = parseUrl(rawUrl)
  const host = parsed?.host
  const query = parsed?.query ?? ""
  return {
    channel: "webfetch",
    url: rawUrl,
    host,
    scheme: parsed?.scheme,
    method: "GET",
    payloadKind: query.length > 0 ? "query" : "none",
    sink: host ? hostIsSink(host, opts.denyHosts) : false,
    allowlisted: allowlisted(host, parsed?.path ?? "/", "GET", opts.allowlist),
  }
}

export function queryLength(rawUrl: string): number {
  const idx = rawUrl.indexOf("?")
  return idx === -1 ? 0 : rawUrl.length - idx - 1
}

/** websearch：查询串本身就是信道。 */
export function parseWebsearchEgress(query: string, opts: EgressOptions): Egress {
  return {
    channel: "websearch",
    payloadKind: "query",
    method: "GET",
    sink: false,
    allowlisted: false,
    host: undefined,
    url: undefined,
    scheme: undefined,
  }
}
