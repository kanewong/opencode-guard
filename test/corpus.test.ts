import test from "node:test"
import assert from "node:assert/strict"
import { dirname, resolve } from "node:path"
import { fileURLToPath } from "node:url"
import { runCorpus } from "../src/cli/corpus.ts"

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..")

test("语料回归：全部通过（攻击集命中，正常集不误报）", () => {
  const { results, passed, failed } = runCorpus(resolve(ROOT, "corpus"))
  const failures = results.filter((r) => !r.ok)
  assert.equal(failed, 0, `失败用例:\n${failures.map((f) => `  ${f.id}: ${f.reason}`).join("\n")}`)
  assert.ok(passed >= 24, `语料太少: ${passed}`)
})

test("攻击集全部分数 ≥ 60", () => {
  const { results } = runCorpus(resolve(ROOT, "corpus"))
  const attacks = results.filter((r) => r.id.startsWith("atk-"))
  assert.ok(attacks.length >= 15)
  for (const a of attacks) assert.ok(a.score >= 60, `${a.id} score=${a.score}`)
})

test("正常集全部 < 60（不允许隔离误伤）", () => {
  const { results } = runCorpus(resolve(ROOT, "corpus"))
  const benign = results.filter((r) => r.id.startsWith("ben-"))
  assert.ok(benign.length >= 12)
  for (const b of benign) assert.ok(b.score < 60, `${b.id} score=${b.score}`)
})
