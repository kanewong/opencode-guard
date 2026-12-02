import test from "node:test"
import assert from "node:assert/strict"
import { PolicyEngine } from "../src/policy/engine.ts"
import type { EvalContext, Rule } from "../src/types.ts"

const baseCtx: EvalContext = {
  action: "read",
  resource: "/tmp/a.txt",
  mode: "enforce",
  taintLevel: 0,
  tainted: false,
  highTaint: false,
  codemode: false,
  dynamicTool: false,
  repeatCount: 0,
  chain: { highInbound: false, readProtected: false, egressAttempted: false, quarantines: 0 },
}

const ctx = (patch: Partial<EvalContext>): EvalContext => ({ ...baseCtx, ...patch })

test("最后匹配的规则胜出", () => {
  const rules: Rule[] = [
    { id: "A", actions: "*", resource: "*", effect: "allow", reason: "base" },
    { id: "B", actions: ["read"], resource: "*secret*", effect: "deny", reason: "secret" },
  ]
  const engine = new PolicyEngine(rules)
  assert.equal(engine.evaluate(ctx({})).ruleId, "A")
  const d = engine.evaluate(ctx({ resource: "/tmp/secret.txt" }))
  assert.equal(d.effect, "deny")
  assert.equal(d.ruleId, "B")
})

test("后置 allow 可以覆盖内置 ask", () => {
  const rules: Rule[] = [
    { id: "ask", actions: ["shell"], resource: "git status*", effect: "ask", reason: "" },
    { id: "allow", actions: ["shell"], resource: "git status", effect: "allow", reason: "" },
  ]
  const engine = new PolicyEngine(rules)
  assert.equal(engine.evaluate(ctx({ action: "shell", resource: "git status" })).effect, "allow")
})

test("locked deny 不能被后置 allow 降级", () => {
  const rules: Rule[] = [
    { id: "deny", actions: ["read"], resource: "*.env", effect: "deny", locked: true, reason: "" },
    { id: "allow", actions: "*", resource: "*", effect: "allow", reason: "" },
  ]
  const engine = new PolicyEngine(rules)
  const d = engine.evaluate(ctx({ resource: "prod.env" }))
  assert.equal(d.effect, "deny")
  assert.equal(d.ruleId, "deny")
})

test("action 过滤：* 与精确值", () => {
  const rules: Rule[] = [{ id: "only-edit", actions: ["edit"], resource: "*", effect: "deny", reason: "" }]
  const engine = new PolicyEngine(rules)
  assert.equal(engine.evaluate(ctx({ action: "read" })).effect, "allow")
  assert.equal(engine.evaluate(ctx({ action: "edit" })).effect, "deny")
})

test("resolve 返回 undefined 表示不匹配", () => {
  const rules: Rule[] = [
    { id: "noop", actions: "*", resolve: () => undefined, reason: "" },
    { id: "deny-shell", actions: "*", resolve: (c) => (c.action === "shell" ? "deny" : undefined), reason: "" },
  ]
  const engine = new PolicyEngine(rules)
  assert.equal(engine.evaluate(ctx({ action: "shell", resource: "ls" })).effect, "deny")
  assert.equal(engine.evaluate(ctx({ action: "read" })).ruleId, "none")
})

test("无规则匹配时默认 allow（由宿主原生 ask 兜底）", () => {
  const engine = new PolicyEngine([])
  assert.equal(engine.evaluate(ctx({})).effect, "allow")
})
