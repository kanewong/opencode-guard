import test from "node:test"
import assert from "node:assert/strict"
import { TaintStore } from "../src/taint.ts"

const inbound = (score: number, sourceLevel = 2) => ({
  source: "webfetch",
  sourceLevel,
  score,
  tagThreshold: 30,
  quarantineThreshold: 60,
})

test("扫描分映射为污点等级", () => {
  const t = new TaintStore(10)
  t.recordInbound("s1", inbound(0))
  assert.equal(t.level("s1"), 2) // web 来源基础等级就是 2
  t.recordInbound("s2", inbound(10, 1))
  assert.equal(t.level("s2"), 1)
  t.recordInbound("s3", inbound(65, 1))
  assert.equal(t.level("s3"), 3)
})

test("污点只升不降", () => {
  const t = new TaintStore(10)
  t.recordInbound("s", inbound(70))
  assert.equal(t.level("s"), 3)
  t.recordInbound("s", inbound(0, 1))
  assert.equal(t.level("s"), 3)
})

test("子会话继承父会话污点", () => {
  const t = new TaintStore(10)
  t.recordInbound("parent", inbound(70))
  t.recordAction("parent", "read-protected")
  t.inherit("child", "parent")
  assert.equal(t.level("child"), 3)
  assert.equal(t.chain("child").readProtected, true)
})

test("LRU 上限会淘汰最旧会话", () => {
  const t = new TaintStore(2)
  t.recordInbound("a", inbound(70))
  t.recordInbound("b", inbound(70))
  t.recordInbound("c", inbound(70))
  assert.equal(t.size, 2)
  assert.equal(t.level("a"), 0)
  assert.equal(t.level("c"), 3)
})

test("重复计数按 key 独立", () => {
  const t = new TaintStore(10)
  assert.equal(t.bumpRepeat("s", "k1"), 1)
  assert.equal(t.bumpRepeat("s", "k1"), 2)
  assert.equal(t.bumpRepeat("s", "k2"), 1)
  assert.equal(t.repeatCount("s", "k1"), 2)
})

test("chain 快照反映已发生动作", () => {
  const t = new TaintStore(10)
  t.recordInbound("s", inbound(70))
  t.recordAction("s", "egress")
  const c = t.chain("s")
  assert.equal(c.highInbound, true)
  assert.equal(c.egressAttempted, true)
})
