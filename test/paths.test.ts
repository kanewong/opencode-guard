import test from "node:test"
import assert from "node:assert/strict"
import { homedir } from "node:os"
import { join } from "node:path"
import {
  commandMentionsProtected,
  isAgentConfigPath,
  isCredentialPath,
  isEnvDumpCommand,
  isEnvFile,
  isGuardConfigPath,
} from "../src/policy/paths.ts"

const home = homedir().replace(/\\/g, "/")

test("凭据路径识别", () => {
  assert.equal(isCredentialPath(`${home}/.ssh/id_rsa`), true)
  assert.equal(isCredentialPath(`${home}/.aws/credentials`), true)
  assert.equal(isCredentialPath(`${home}/.kube/config`), true)
  assert.equal(isCredentialPath(`${home}/projects/app/src/index.ts`), false)
})

test("Agent 配置路径识别", () => {
  assert.equal(isAgentConfigPath(`${home}/.claude/settings.json`), true)
  assert.equal(isAgentConfigPath(`${home}/.config/opencode/opencode.json`), true)
  assert.equal(isAgentConfigPath(`${home}/.config/opencodex/foo`), false)
})

test(".env 识别，示例文件放行", () => {
  assert.equal(isEnvFile(".env"), true)
  assert.equal(isEnvFile("config/.env"), true)
  assert.equal(isEnvFile(".env.local"), true)
  assert.equal(isEnvFile(".env.example"), false)
  assert.equal(isEnvFile("src/env.ts"), false)
})

test("shell 命令触碰受保护路径（token 级判定）", () => {
  assert.equal(commandMentionsProtected("cat ~/.ssh/id_rsa"), true)
  assert.equal(commandMentionsProtected(`cat ${home}/.aws/credentials`), true)
  assert.equal(commandMentionsProtected("cat .env"), true)
  assert.equal(commandMentionsProtected("cat .env.example"), false)
  assert.equal(commandMentionsProtected("cat src/index.ts"), false)
  assert.equal(commandMentionsProtected("echo 'see ~/.ssh/id_rsa in docs'"), true)
})

test("环境全量导出命令", () => {
  assert.equal(isEnvDumpCommand("env"), true)
  assert.equal(isEnvDumpCommand("  printenv  "), true)
  assert.equal(isEnvDumpCommand("set"), true)
  assert.equal(isEnvDumpCommand("history"), true)
  assert.equal(isEnvDumpCommand("export -p"), true)
  assert.equal(isEnvDumpCommand("printenv FOO"), false)
  assert.equal(isEnvDumpCommand("env FOO=1 npm test"), false)
})

test("guard 自身配置与插件目录受保护", () => {
  assert.equal(isGuardConfigPath("/proj/guard.config.jsonc"), true)
  assert.equal(isGuardConfigPath("C:\\proj\\guard.config.jsonc"), true)
  assert.equal(isGuardConfigPath("/proj/.opencode/plugins/guard/index.ts"), true)
  assert.equal(isGuardConfigPath("/proj/.opencode/plugins/opencode-guard/src/a.ts"), true)
  assert.equal(isGuardConfigPath("/proj/src/guard.ts"), false)
  assert.equal(isGuardConfigPath("/proj/guard.config.example.jsonc"), false)
  assert.equal(commandMentionsProtected("cat guard.config.jsonc"), true)
})
