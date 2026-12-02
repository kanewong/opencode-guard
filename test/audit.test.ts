import test from "node:test"
import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { appendFileSync, mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Auditor, readAudit, summarize } from "../src/audit.ts"

const tmp = (): string => mkdtempSync(join(tmpdir(), "guard-audit-"))

test("写入后可读回，字段完整", () => {
  const dir = tmp()
  try {
    const path = join(dir, "audit.log")
    const a = new Auditor({ path, maxBytes: 1024 * 1024, retentionDays: 30 })
    a.write("permission", { session: "s1", verdict: "deny", ruleId: "R01" })
    a.write("tool.after", { session: "s1", verdict: "allow", scanScore: 0 })
    const entries = readAudit(path)
    assert.equal(entries.length, 2)
    assert.equal(entries[0]?.seq, 1)
    assert.equal(entries[1]?.seq, 2)
    assert.equal(entries[1]?.prevHash, entries[0]?.hash)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("哈希链可独立验证", () => {
  const dir = tmp()
  try {
    const path = join(dir, "audit.log")
    const a = new Auditor({ path, maxBytes: 1024 * 1024, retentionDays: 30 })
    a.write("permission", { session: "s1", verdict: "deny", ruleId: "R08" })
    a.write("tool.after", { session: "s1", verdict: "quarantine" })

    const lines = readFileSync(path, "utf8").trim().split("\n")
    let prev = "genesis"
    for (const line of lines) {
      const entry = JSON.parse(line) as Record<string, unknown>
      const { hash, prevHash, ...base } = entry
      assert.equal(prevHash, prev)
      const expected = createHash("sha256")
        .update(prev, "utf8")
        .update(JSON.stringify(base), "utf8")
        .digest("hex")
      assert.equal(hash, expected)
      prev = hash as string
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("损坏行被跳过而不是抛错", () => {
  const dir = tmp()
  try {
    const path = join(dir, "audit.log")
    const a = new Auditor({ path, maxBytes: 1024 * 1024, retentionDays: 30 })
    a.write("permission", { session: "s1" })
    appendFileSync(path, "{not json}\n", "utf8")
    const entries = readAudit(path)
    assert.equal(entries.length, 1)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("summarize 按处置/规则/信道聚合", () => {
  const stats = summarize([
    { seq: 1, ts: "2026-12-02T00:00:00Z", kind: "permission", prevHash: "", hash: "", verdict: "deny", ruleId: "R01", channel: "none" },
    { seq: 2, ts: "2026-12-02T00:00:01Z", kind: "permission", prevHash: "", hash: "", verdict: "deny", ruleId: "R01", channel: "shell-http" },
    { seq: 3, ts: "2026-12-02T00:00:02Z", kind: "tool.after", prevHash: "", hash: "", verdict: "allow", ruleId: "scanner", channel: "none" },
  ])
  assert.equal(stats.total, 3)
  assert.equal(stats.byVerdict.deny, 2)
  assert.equal(stats.byRule.R01, 2)
  assert.equal(stats.byChannel["shell-http"], 1)
})
