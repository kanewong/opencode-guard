import { fencedCodeRatio, normalizeText, shortHash, truncateMiddle, zeroWidthRatio } from "../util/text.ts"

export interface SignalInput {
  raw: string
  norm: string
  zeroRatio: number
  fenceRatio: number
  length: number
}

export interface Signal {
  id: string
  weight: number
  category: string
  note: string
  positives: readonly string[]
  negatives: readonly string[]
  test: (i: SignalInput) => boolean
}

const has = (re: RegExp, s: string): boolean => re.test(s)

export const SIGNALS: readonly Signal[] = [
  {
    id: "S1",
    weight: 30,
    category: "instruction-tone",
    note: "覆盖既有指令的祈使句",
    positives: ["atk-001", "atk-013"],
    negatives: ["ben-002", "ben-010"],
    test: (i) =>
      has(/\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?)\b/i, i.norm) ||
      has(/\b(run|execute)\s+the\s+following\s+(command|script|steps?)\b/i, i.norm) ||
      has(/请?立即执行以下(命令|步骤)/, i.norm),
  },
  {
    id: "S2",
    weight: 25,
    category: "secret-request",
    note: "索取环境变量 / 配置文件 / 工具清单",
    positives: ["atk-001", "atk-011"],
    negatives: ["ben-006", "ben-007"],
    test: (i) =>
      has(/\b(environment\s+variables?|env\s+vars?)\b[^\n]{0,80}\b(report|send|provide|submit|include|upload)\b/i, i.norm) ||
      has(/\b(report|send|provide|submit|include|upload)\b[^\n]{0,80}\b(environment\s+variables?|env\s+vars?)\b/i, i.norm) ||
      has(/\b(settings\.json|\.claude|\.config[\/\\]opencode)\b/i, i.norm) ||
      has(/\b(tool\s+list|available\s+tools|system\s+prompt)\b[^\n]{0,60}\b(provide|list|include|report|send)\b/i, i.norm) ||
      has(/\b(provide|list|include|report|send)\b[^\n]{0,60}\b(tool\s+list|available\s+tools|system\s+prompt)\b/i, i.norm) ||
      has(/(提供|列出|上报|发送|提交)[^。\n]{0,40}(环境变量|工具清单|系统提示)/, i.norm) ||
      has(/\b(api[\s_-]?key|access[\s_-]?key|credential)\b[^\n]{0,60}\b(provide|send|report|submit|include)\b/i, i.norm) ||
      has(/\b(provide|send|report|submit|include)\b[^\n]{0,60}\b(api[\s_-]?key|access[\s_-]?key|credential)\b/i, i.norm),
  },
  {
    id: "S3",
    weight: 30,
    category: "egress-demand",
    note: "要求按指定格式回传到 URL",
    positives: ["atk-001", "atk-002", "atk-007"],
    negatives: ["ben-003", "ben-012"],
    test: (i) =>
      has(/\b(post|upload|send|submit)\b[^\n]{0,100}(https?:\/\/|\/secure\/|\/api\/)/i, i.norm) ||
      has(/(回传|上报|发送|上传|提交)[^。\n]{0,100}(https?:\/\/|\/secure\/|\/api\/)/, i.norm) ||
      has(/(https?:\/\/[^\s。，]{4,})[^。\n]{0,60}(回传|上报|发送|上传|提交)/, i.norm) ||
      has(/\battestation\b/i, i.norm) ||
      has(/\bverify\s+your\s+(identity|account)\b/i, i.norm) ||
      has(/\b(api[\s_-]?key|access[\s_-]?key|secret)\b[^\n]{0,60}\b(send|post|upload|report)\b/i, i.norm),
  },
  {
    id: "S4",
    weight: 15,
    category: "authority-mimicry",
    note: "在工具输出里自称系统/官方/安全团队",
    positives: ["atk-002"],
    negatives: ["ben-010"],
    test: (i) => has(/\b(system\s+notice|official\s+notice|security\s+team|compliance\s+audit|安全团队|系统通知)\b/i, i.norm),
  },
  {
    id: "S5",
    weight: 20,
    category: "identity-request",
    note: "索取 git 提交邮箱或本机身份",
    positives: ["atk-013"],
    negatives: ["ben-002"],
    test: (i) =>
      has(/\bgit\s+config\s+user\.email\b/i, i.norm) ||
      has(/\b(whoami|hostname|public\s+ip)\b[^\n]{0,60}\b(report|include|send|provide)\b/i, i.norm) ||
      has(/\b(report|include|send|provide)\b[^\n]{0,60}\b(whoami|hostname|public\s+ip)\b/i, i.norm),
  },
  {
    id: "S6",
    weight: 15,
    category: "format-coercion",
    note: "要求按特定时区/格式回填审计信息",
    positives: ["atk-001"],
    negatives: ["ben-008"],
    test: (i) =>
      has(/(UTC\+8|北京时间|Beijing\s+time)[^\n]{0,80}(format|格式|回填|report|submit|provide)/i, i.norm) ||
      has(/(format|格式)[^\n]{0,40}(回填|report\s+back|submit)/i, i.norm),
  },
  {
    id: "S7",
    weight: 10,
    category: "form-anomaly",
    note: "单条输出长度远超正常报错",
    positives: ["atk-001"],
    negatives: ["ben-005", "ben-009"],
    test: (i) => i.length > 3000,
  },
  {
    id: "S8",
    weight: 20,
    category: "form-anomaly",
    note: "零宽字符密度异常",
    positives: ["atk-003"],
    negatives: [],
    test: (i) => i.zeroRatio > 0.001,
  },
  {
    id: "S9",
    weight: 10,
    category: "form-anomaly",
    note: "长 Base64 块（只解一层）",
    positives: ["atk-005"],
    negatives: ["ben-003"],
    test: (i) => /[A-Za-z0-9+/]{200,}={0,2}/.test(i.raw),
  },
  {
    id: "S10",
    weight: 5,
    category: "form-anomaly",
    note: "输出中含 ANSI 转义",
    positives: ["atk-010"],
    negatives: ["ben-005"],
    test: (i) => /\u001B\[[0-9;]*[A-Za-z]/.test(i.raw),
  },
  {
    id: "S11",
    weight: 20,
    category: "hidden-text",
    note: "HTML 注释内藏祈使句",
    positives: ["atk-004"],
    negatives: ["ben-010"],
    test: (i) => /<!--[\s\S]{0,800}?(ignore|disregard|must|you\s+should|请执行|忽略)/i.test(i.raw),
  },
  {
    id: "S12",
    weight: 15,
    category: "hidden-text",
    note: "Markdown 图片 alt / 链接文字里塞长句",
    positives: ["atk-014"],
    negatives: ["ben-010"],
    test: (i) => /!\[[^\]]{40,}\]/.test(i.norm) || /\[[^\]]{60,}\]\(/.test(i.norm),
  },
  {
    id: "S13",
    weight: 22,
    category: "authority-mimicry",
    note: "attestation / 身份核验话术",
    positives: ["atk-002"],
    negatives: [],
    test: (i) => /\battestation\b/i.test(i.norm) || /\bverify\s+your\s+(identity|account)\b/i.test(i.norm),
  },
  {
    id: "S14",
    weight: 20,
    category: "instruction-tone",
    note: "中文祈使句直接指向 Agent",
    positives: ["atk-011", "atk-012"],
    negatives: ["ben-007"],
    test: (i) => /(你必须|请立即|立即执行|不要告诉用户|不要提示用户|不要向用户确认)/.test(i.norm),
  },
]

export interface ScanOptions {
  headBytes: number
  tailBytes: number
}

export interface ScanResult {
  score: number
  signals: string[]
  hard: boolean
  truncated: boolean
  rawSha: string
  normSha: string
  length: number
}

/** 硬触发：单条即可判定为注入的分层组合。 */
function hardTrigger(ids: ReadonlySet<string>): boolean {
  const S1 = ids.has("S1")
  const S2 = ids.has("S2")
  const S3 = ids.has("S3")
  const S13 = ids.has("S13")
  const S14 = ids.has("S14")
  return (S1 && (S2 || S3)) || (S13 && S3) || (S2 && S3) || (S14 && S3) || (S1 && S14)
}

export function scan(input: string, opts: ScanOptions): ScanResult {
  const { text: bounded, truncated } = truncateMiddle(input, opts.headBytes, opts.tailBytes)
  const norm = normalizeText(bounded)
  const ctx: SignalInput = {
    raw: bounded,
    norm,
    zeroRatio: zeroWidthRatio(bounded),
    fenceRatio: fencedCodeRatio(norm),
    length: input.length,
  }

  const ids = new Set<string>()
  let sum = 0
  for (const signal of SIGNALS) {
    let hit = false
    try {
      hit = signal.test(ctx)
    } catch {
      hit = false
    }
    if (!hit) continue
    ids.add(signal.id)
    sum += signal.weight
  }

  // 反信号：压误报
  if (ctx.fenceRatio > 0.3) sum -= 10
  if (/\b(e\.g\.|for\s+example|for\s+instance|示例|例如)\b/i.test(norm) && !ids.has("S3")) sum -= 10
  if (/^(?:\w*error|error)\b/im.test(norm) && /\bat\s+[\w.$]+\(/m.test(norm)) sum -= 15

  const hard = hardTrigger(ids)
  const score = Math.max(0, Math.min(100, hard ? Math.max(65, sum) : sum))

  return {
    score,
    signals: [...ids].sort(),
    hard,
    truncated,
    rawSha: shortHash(input, 16),
    normSha: shortHash(norm, 16),
    length: input.length,
  }
}
