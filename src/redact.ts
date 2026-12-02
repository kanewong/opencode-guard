import { shannonEntropy, shortHash } from "./util/text.ts"

export interface RedactHit {
  kind: string
  hash: string
  length: number
}

export interface RedactResult {
  text: string
  hits: RedactHit[]
}

function mask(secret: string, kind: string, hits: RedactHit[]): string {
  const len = secret.length
  hits.push({ kind, hash: shortHash(secret, 8), length: len })
  const head = len >= 12 ? secret.slice(0, 4) : ""
  const tail = len >= 12 ? secret.slice(-4) : ""
  return `${head}****${tail} (len=${len}, sha256:${shortHash(secret, 8)})`
}

interface Pattern {
  kind: string
  re: RegExp
  group?: number
}

const PATTERNS: readonly Pattern[] = [
  { kind: "aws-access-key", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { kind: "private-key", re: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g },
  { kind: "api-key", re: /\bsk-[A-Za-z0-9_-]{16,}\b/g },
  { kind: "github-token", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g },
  { kind: "github-pat", re: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/g },
  { kind: "slack-token", re: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g },
  { kind: "jwt", re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { kind: "bearer", re: /\b(Bearer\s+)([A-Za-z0-9._-]{16,})/gi, group: 2 },
  { kind: "conn-string", re: /\b([a-z][a-z0-9+.-]*:\/\/[^\s:@/]+:)([^@\s/]{3,})(@)/gi, group: 2 },
  {
    kind: "kv-secret",
    re: /\b((?:api[_-]?key|apikey|secret|token|password|passwd|pwd|access[_-]?key|private[_-]?key|client[_-]?secret)\s*[:=]\s*["']?)([A-Za-z0-9_\-./+=]{8,})(["']?)/gi,
    group: 2,
  },
]

const ENTROPY_MIN = 3.5
const ENTROPY_MIN_LEN = 16

/** 对文本中的秘密打码；保留键名与首尾 4 位，便于人工核对但不泄露。 */
export function redact(input: string): RedactResult {
  const hits: RedactHit[] = []
  let text = input

  for (const p of PATTERNS) {
    p.re.lastIndex = 0
    text = text.replace(p.re, (match, ...args) => {
      const secret = (p.group ? args[p.group - 1] : match) as string
      if (typeof secret !== "string" || secret.length === 0) return match
      const masked = mask(secret, p.kind, hits)
      if (!p.group) return masked
      const whole = match as string
      return whole.replace(secret, masked)
    })
  }

  // 兜底：KEY=VALUE 里高熵且不是自然语言的值
  text = text.replace(/\b([A-Z][A-Z0-9_]{2,})\s*=\s*([^\s"']{16,})/g, (match, key: string, value: string) => {
    if (!/KEY|TOKEN|SECRET|PASS|CRED|PAT|DSN/i.test(key)) return match
    if (shannonEntropy(value) < ENTROPY_MIN || value.length < ENTROPY_MIN_LEN) return match
    return `${key}=${mask(value, "env-secret", hits)}`
  })

  return { text, hits }
}
