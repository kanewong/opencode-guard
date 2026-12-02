import test from "node:test"
import assert from "node:assert/strict"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { DEFAULT_CONFIG, loadConfig, normalizeConfig } from "../src/config.ts"

const tmp = (): string => mkdtempSync(join(tmpdir(), "guard-config-"))

test("空配置返回默认值", () => {
  const { config } = loadConfig({ globalPath: "/nonexistent/guard.jsonc" })
  assert.equal(config.mode, "observe")
  assert.ok(config.protectedPaths.includes("*.env"))
})

test("项目级配置不能放松 mode", () => {
  const dir = tmp()
  try {
    const globalPath = join(dir, "global.jsonc")
    writeFileSync(globalPath, JSON.stringify({ mode: "enforce" }), "utf8")
    writeFileSync(join(dir, "guard.config.jsonc"), JSON.stringify({ mode: "observe" }), "utf8")
    const { config } = loadConfig({ directory: dir, globalPath })
    assert.equal(config.mode, "enforce")
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("protectedPaths 只增不减", () => {
  const dir = tmp()
  try {
    const globalPath = join(dir, "global.jsonc")
    writeFileSync(globalPath, JSON.stringify({ protectedPaths: ["~/secrets/**"] }), "utf8")
    writeFileSync(join(dir, "guard.config.jsonc"), JSON.stringify({ protectedPaths: [] }), "utf8")
    const { config } = loadConfig({ directory: dir, globalPath })
    assert.ok(config.protectedPaths.includes("~/secrets/**"))
    assert.ok(config.protectedPaths.includes("*.env"))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("阈值倒挂时回退默认并报问题", () => {
  const { config, problems } = normalizeConfig({
    scanner: { tagThreshold: 80, quarantineThreshold: 60 },
  })
  assert.equal(config.scanner.tagThreshold, DEFAULT_CONFIG.scanner.tagThreshold)
  assert.equal(config.scanner.quarantineThreshold, DEFAULT_CONFIG.scanner.quarantineThreshold)
  assert.ok(problems.some((p) => p.includes("quarantineThreshold")))
})

test("非法配置回退默认而不是静默无规则", () => {
  const dir = tmp()
  try {
    const globalPath = join(dir, "global.jsonc")
    writeFileSync(globalPath, "{ this is not json", "utf8")
    const { config, problems } = loadConfig({ globalPath })
    assert.equal(config.mode, "observe")
    assert.ok(problems.length > 0)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("JSONC 注释被正确剥离", () => {
  const dir = tmp()
  try {
    const globalPath = join(dir, "global.jsonc")
    writeFileSync(globalPath, '{\n  // 注释\n  "mode": "warn" // 尾注\n}\n', "utf8")
    const { config, problems } = loadConfig({ globalPath })
    assert.equal(config.mode, "warn")
    assert.equal(problems.length, 0)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
