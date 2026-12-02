import test from "node:test"
import assert from "node:assert/strict"
import { homedir } from "node:os"
import { join } from "node:path"
import { expandHome, globToRegExp, matchGlob, toAbsolute } from "../src/util/glob.ts"

test("glob: * 可以跨目录分隔符", () => {
  assert.equal(matchGlob("*/.ssh/*", "cat ~/.ssh/id_rsa"), true)
  assert.equal(matchGlob("*/.ssh/*", "cat ~/.ssh/id_rsa".replace("~", homedir().replace(/\\/g, "/"))), true)
  assert.equal(matchGlob("*.env", ".env"), true)
  assert.equal(matchGlob("*.env", "config/.env"), true)
  assert.equal(matchGlob("*.env", "config/.env.local"), false)
})

test("glob: ? 只匹配一个字符", () => {
  assert.equal(matchGlob("a?c", "abc"), true)
  assert.equal(matchGlob("a?c", "ac"), false)
  assert.equal(matchGlob("a?c", "abbc"), false)
})

test("glob: 元字符按字面量处理", () => {
  assert.equal(matchGlob("a.b", "a.b"), true)
  assert.equal(matchGlob("a.b", "axb"), false)
  assert.equal(globToRegExp("a+b").test("a+b"), true)
})

test("expandHome 展开 ~ 与 $HOME", () => {
  const home = homedir().replace(/\\/g, "/")
  assert.equal(expandHome("~/.ssh/id_rsa"), `${home}/.ssh/id_rsa`)
  assert.equal(expandHome("$HOME/.aws/credentials"), `${home}/.aws/credentials`)
  assert.equal(expandHome("~"), home)
})

test("toAbsolute 基于工作目录解析相对路径", () => {
  assert.equal(toAbsolute("/work/proj", "src/a.ts"), "/work/proj/src/a.ts")
  assert.equal(toAbsolute("/work/proj", "/etc/passwd"), "/etc/passwd")
})

test("windows 绝对路径反斜杠归一", () => {
  assert.equal(globToRegExp("C:/Users/x/.ssh/*").test("C:/Users/x/.ssh/id_rsa"), true)
})
