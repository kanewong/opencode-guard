# 更新日志

本文件格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [Unreleased]

### Added

- `DESIGN.md` v0.2：以 OpenCode V2（`@opencode/plugin` 2.4.3）为基线的设计定稿
  - 四层架构：L0 静态 floor / L1 动作关 / L2 内容关 / L3 会话污点
  - 10 条外发信道（E1–E10），覆盖 GET query、websearch、图片 prompt、Code Mode、MCP、subagent
  - 父子会话污点继承、压缩防洗白
  - 供应链威胁 T7 与插件来源审计
- `floor.permissions.jsonc`：70 条 L0 静态规则，插件失效时仍然生效
- 开源标配：`SECURITY.md` / `CONTRIBUTING.md` / `CODE_OF_CONDUCT.md` / issue 与 PR 模板 / CI

### Changed

- 从 v0.1 的 `@opencode-ai/plugin` V1 hook 迁移到 V2 域级 hook（`permission.evaluate` 为主阻断点）
- 删除自研 shell 词法切分 / glob / JSONC，复用宿主原生能力
- 测试链从 `bun test` 改为 `node --test`（Node 24 原生 TS）

### Removed

- v0.1 中「插件崩溃时 TUI 醒目提示」——插件崩溃时无法自我提示，改由 L0 floor + `guard doctor` 兜底

## [0.1.0] - 2026-12-02（未发布，仅存档）

### Added

- 初版设计文档（存档于 [`docs/source-design-v0.1.md`](./docs/source-design-v0.1.md)），锚定 OpenCode v1 插件 API

> 0.1.0 只存在于设计文档层面，未打 tag、未发布。
