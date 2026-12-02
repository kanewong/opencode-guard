# 更新日志

本文件格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [Unreleased]

### Added

- **Phase 2**（会话防御）
  - `src/compaction.ts`：压缩前复扫历史消息，命中则要求摘要保留不可信标记
  - `guard replay <sessionID>`：导出某会话的攻击时间线，含首个阻断点
  - `tui.ts`：订阅 `permission.asked` 显示 toast（服务端不受其影响）
  - `spike/mcp/server.mjs`：零依赖 stdio MCP server，用于真机验证 MCP 门控
  - `spike/evprobe`：事件结构探针（抓出 `session.created` 的真实字段）
  - 真机验证：MCP 直连进 `permission.evaluate`、Code Mode 内 MCP 走 `execute.before`、子会话 `taint.inherit`
  - 单测增至 100 个

### Fixed

- `execute` 未列入内置工具，导致任何一次 Code Mode 调用都会把会话标成污点 2（自我污染）
- `session.created` 的父子关系在 `event.data.parentID`，原实现读 `properties.info` 导致污点继承从未生效

### Added（Phase 1）

- 插件本体：`index.ts` + `src/`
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
