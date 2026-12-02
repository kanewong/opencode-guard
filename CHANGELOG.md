# 更新日志

本文件格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [Unreleased]

### Added

- **Phase 1 实现**（`index.ts` + `src/`）
  - `src/policy/engine.ts` 规则求值器：最后匹配胜出、`locked` deny 不可降级
  - `src/policy/rules.ts` 20 条内置规则（R01–R20），含 10 条外发信道
  - `src/policy/egress.ts` 信道分类与主机/方法/载荷提取（不做 shell AST）
  - `src/scanner/` 14 条信号 + 4 条反信号 + 4 条硬触发，NFKC/零宽归一化
  - `src/taint.ts` 会话污点 LRU、父子继承、重复计数
  - `src/redact.ts` 秘密打码（云 AK、JWT、私钥、连接串、高熵 KEY=VALUE）
  - `src/audit.ts` JSONL + 哈希链 + 轮转 + 汇总
  - `src/hooks/register.ts` V2 hook 接线（permission / execute.before|after / shell / context / compaction / event）
  - `src/cli/` `guard doctor|scan|report|corpus`
  - `corpus/` 攻击 15 条 + 正常 12 条（`attacks.jsonl` / `benign.jsonl`）
  - `test/` 75 个用例，`node --test` 全绿
- `guard.config.example.jsonc`
- `spike/` Phase 0 探针插件与沙箱脚本

### Changed

- 测试链从 `bun test` 改为 `node --test`（Node 24 原生 TS）
- 从 v0.1 的 `@opencode-ai/plugin` V1 hook 迁移到 V2 域级 hook（`permission.evaluate` 为主阻断点）

### Removed

- v0.1 中「插件崩溃时 TUI 醒目提示」——插件崩溃时无法自我提示，改由 L0 floor + `guard doctor` 兜底

## [0.1.0] - 2026-12-02（未发布，仅存档）

### Added

- 初版设计文档（存档于 [`docs/source-design-v0.1.md`](./docs/source-design-v0.1.md)），锚定 OpenCode v1 插件 API

> 0.1.0 只存在于设计文档层面，未打 tag、未发布。
