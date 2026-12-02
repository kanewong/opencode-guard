import test from "node:test"
import assert from "node:assert/strict"
import { scrubEnv } from "../src/env.ts"

const env = {
  PATH: "/usr/bin",
  HOME: "/home/me",
  OPENAI_API_KEY: "sk-xxx",
  AWS_SECRET_ACCESS_KEY: "yyy",
  GITHUB_TOKEN: "zzz",
  DB_PASSWORD: "ppp",
  NPM_CONFIG_TOKEN: "keep-me",
  LANG: "en_US.UTF-8",
}

test("密钥类变量被剔除，普通变量保留", () => {
  const { env: out, removed } = scrubEnv(env, ["*KEY*", "*TOKEN*", "*SECRET*", "*PASSWORD*"], [])
  assert.equal(out.OPENAI_API_KEY, undefined)
  assert.equal(out.AWS_SECRET_ACCESS_KEY, undefined)
  assert.equal(out.GITHUB_TOKEN, undefined)
  assert.equal(out.DB_PASSWORD, undefined)
  assert.equal(out.NPM_CONFIG_TOKEN, undefined)
  assert.equal(out.PATH, "/usr/bin")
  assert.equal(out.LANG, "en_US.UTF-8")
  assert.equal(removed.length, 5)
})

test("白名单可以加回个别变量", () => {
  const { env: out, removed } = scrubEnv(env, ["*TOKEN*"], ["NPM_CONFIG_TOKEN"])
  assert.equal(out.NPM_CONFIG_TOKEN, "keep-me")
  assert.equal(out.GITHUB_TOKEN, undefined)
  assert.deepEqual(removed, ["GITHUB_TOKEN"])
})

test("匹配大小写不敏感", () => {
  const { removed } = scrubEnv({ github_token: "x", Path: "/bin" }, ["*TOKEN*"], [])
  assert.deepEqual(removed, ["github_token"])
})

test("不误伤路径名里的 key", () => {
  const { env: out } = scrubEnv({ PATH: "/opt/keytool/bin" }, ["*KEY*"], [])
  assert.equal(out.PATH, "/opt/keytool/bin")
})
