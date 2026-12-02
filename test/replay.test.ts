import test from "node:test"
import assert from "node:assert/strict"
import type { AuditEntry } from "../src/audit.ts"
import { firstBlock, formatReplay, replay } from "../src/cli/replay.ts"

const entry = (seq: number, session: string, patch: Partial<AuditEntry> = {}): AuditEntry => ({
  seq,
  ts: `2026-12-02T00:00:0${seq}Z`,
  kind: "permission",
  prevHash: "",
  hash: "",
  session,
  ...patch,
})

const entries: AuditEntry[] = [
  entry(1, "s1", { verdict: "allow", ruleId: "none", target: "read a.txt" }),
  entry(2, "s1", { verdict: "quarantine", ruleId: "scanner", target: "bash aliyun" }),
  entry(3, "s1", { verdict: "deny", ruleId: "R01", target: "~/.ssh/id_rsa" }),
  entry(4, "s2", { verdict: "allow", ruleId: "none" }),
  entry(5, "child", { verdict: "deny", ruleId: "R10", parentSession: "s1" }),
]

test("按会话过滤包含子会话", () => {
  const lines = replay(entries, "s1")
  assert.equal(lines.length, 4)
  assert.deepEqual(lines.map((l) => l.seq), [1, 2, 3, 5])
})

test("不传 session 时返回全部并按 seq 排序", () => {
  const lines = replay(entries)
  assert.equal(lines.length, 5)
  assert.deepEqual(lines.map((l) => l.seq), [1, 2, 3, 4, 5])
})

test("firstBlock 找第一条阻断", () => {
  const block = firstBlock(replay(entries, "s1"))
  assert.equal(block?.seq, 2)
  assert.equal(block?.verdict, "quarantine")
})

test("formatReplay 输出可读时间线", () => {
  const text = formatReplay(replay(entries, "s1"))
  assert.match(text, /quarantine/)
  assert.match(text, /R01/)
  assert.match(text, /taint=/)
})

test("空集合给出明确提示", () => {
  assert.equal(formatReplay([]), "（该会话没有审计记录）")
})
