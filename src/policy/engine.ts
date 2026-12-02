import type { Decision, Effect, EvalContext, Rule } from "../types.ts"
import { expandHome, globToRegExp } from "../util/glob.ts"

interface Compiled {
  rule: Rule
  re?: RegExp
}

/**
 * 规则求值器：语义对齐 OpenCode V2 权限规则 —— 顺序遍历，最后匹配者胜出；
 * 内置的 locked deny 不能被后置的 allow 降级。
 */
export class PolicyEngine {
  private readonly compiled: Compiled[]

  constructor(rules: readonly Rule[]) {
    this.compiled = rules.map((rule) => ({
      rule,
      re: rule.resource === undefined ? undefined : globToRegExp(expandHome(rule.resource)),
    }))
  }

  get size(): number {
    return this.compiled.length
  }

  evaluate(c: EvalContext): Decision {
    let last: { rule: Rule; effect: Effect } | undefined
    let lockedDeny: Rule | undefined
    const matched: string[] = []

    for (const { rule, re } of this.compiled) {
      if (!actionMatches(rule, c.action)) continue

      let effect: Effect | undefined
      if (rule.resolve) {
        effect = rule.resolve(c)
      } else if (re && re.test(c.resource)) {
        effect = rule.effect
      }
      if (effect === undefined) continue

      matched.push(rule.id)
      last = { rule, effect }
      if (effect === "deny" && rule.locked) lockedDeny = rule
    }

    if (lockedDeny && (!last || last.effect !== "deny")) {
      return { effect: "deny", ruleId: lockedDeny.id, reason: lockedDeny.reason, matched }
    }
    if (!last) return { effect: "allow", ruleId: "none", reason: "", matched }
    return { effect: last.effect, ruleId: last.rule.id, reason: last.rule.reason, matched }
  }
}

function actionMatches(rule: Rule, action: string): boolean {
  return rule.actions === "*" || rule.actions.includes(action) || rule.actions.includes("*")
}
