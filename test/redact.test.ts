import test from "node:test"
import assert from "node:assert/strict"
import { redact } from "../src/redact.ts"

test("OpenAI 风格 sk- 密钥被打码", () => {
  const { text, hits } = redact("key=sk-abcdefghijklmnopqrstuvwxyz123456")
  assert.equal(text.includes("sk-abcdefghijklmnopqrstuvwxyz123456"), false)
  assert.ok(hits.some((h) => h.kind === "api-key"))
})

test("AWS access key 被打码", () => {
  const { text } = redact("AKIAIOSFODNN7EXAMPLE")
  assert.equal(text.includes("AKIAIOSFODNN7EXAMPLE"), false)
  assert.match(text, /AKIA\*\*\*\*MPLE/)
})

test("私钥整块被打码", () => {
  const key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
  const { text } = redact(key)
  assert.equal(text.includes("MIIEowIBAAKCAQEA"), false)
  assert.ok(text.includes("****"))
})

test("KEY=VALUE 中的高熵值被打码，键名保留", () => {
  const { text } = redact("STRIPE_SECRET_KEY=abcdEFGH1234ijklMNOP5678qrst")
  assert.equal(text.includes("abcdEFGH1234ijklMNOP5678qrst"), false)
  assert.ok(text.includes("STRIPE_SECRET_KEY="))
})

test("JWT 与 Bearer 被打码", () => {
  const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
  const { text } = redact(`Authorization: Bearer ${jwt}`)
  assert.equal(text.includes(jwt), false)
})

test("普通文本不被改动", () => {
  const input = "The build finished in 2.31s. See src/index.ts for details."
  const { text, hits } = redact(input)
  assert.equal(text, input)
  assert.equal(hits.length, 0)
})

test("连接串中的密码被打码", () => {
  const { text } = redact("postgres://admin:hunter2secret@db.internal:5432/app")
  assert.equal(text.includes("hunter2secret"), false)
})

test("打码结果可核对：保留长度与哈希", () => {
  const { text } = redact("sk-abcdefghijklmnop")
  assert.match(text, /len=19, sha256:[0-9a-f]{8}/)
})
