# 贡献指南

感谢参与。这个项目的核心资产是**语料**和**规则**，代码反而是最短的部分——所以下面的规则主要围绕这两件事。

## 开发环境

| 依赖 | 版本 | 说明 |
|---|---|---|
| Node.js | ≥ 24 | 原生运行 TypeScript，无需构建步骤 |
| Git | 任意 | — |
| Bun | 可选 | 仅用于验证宿主兼容性，**不是**必需 |

```bash
git clone https://github.com/kanewong/opencode-guard.git
cd opencode-guard
node --test              # 单元 + 语料回归
node scripts/check-floor.mjs   # 校验 L0 规则文件
```

## 仓库结构

```
DESIGN.md                 设计文档（改设计先改这里）
floor.permissions.jsonc   L0 静态规则
src/policy/rules.ts       L1 动态规则（与 floor 同源生成）
src/scanner/signals/      扫描信号（数据，非逻辑）
corpus/attacks/           攻击语料
corpus/benign/            正常语料（压误报用）
docs/                     v0.1 存档
```

## 三条硬规矩

1. **改规则必须带语料。** 新增/修改任一规则或信号，PR 里必须同时出现：≥1 条触发它的攻击样本，≥1 条不该被它触发的正常样本。没有语料的规则 PR 不予合并。
2. **改设计必须改 DESIGN.md。** 代码与文档不一致时，以 DESIGN.md 为准；如果实现需要偏离设计，先在 PR 里说明理由并更新文档。
3. **零运行时依赖。** 只用 `node:` 内置模块。引入任何第三方包都需要单独讨论，并说明为什么不能自己写 60 行。

## 加一条扫描信号

信号是数据，不是逻辑。在 `src/scanner/signals/` 下新增一个导出对象：

```ts
export const S15 = {
  id: "S15",
  category: "S5-form-anomaly",
  weight: 20,
  // 归一化后的文本上匹配；不要加 g/y 标志
  test: (text: string) => /…/.test(text),
  // 必须是语料里真实存在的 ID
  positives: ["atk-031", "atk-044"],
  negatives: ["ben-012", "ben-027"],
  note: "一句话说明为什么这条信号有区分度",
}
```

提交前自查：

- [ ] 正例确实命中，反例确实不命中（`node --test` 会验证）；
- [ ] 没有在代码块/注释场景上误伤（对应反信号 N1）；
- [ ] 权重与附录 B 的档位一致（软信号 5–25，硬触发 ≥60）。

## 加一条拦截规则

1. 在 `src/policy/rules.ts` 里加规则，`id` 顺延（`R21`、`R22`…），**必须**写 `reason`——它会直接展示给用户；
2. 如果需要同步到 L0，在 `floor.permissions.jsonc` 里加等价条目，并在 PR 描述里说明两者为何等价；
3. 补语料：一条应触发的攻击样本 + 一条不应触发的正常样本；
4. 更新 [DESIGN.md 附录 A](./DESIGN.md)。

规则 id 一旦发布**不复用**，删除的规则在 `CHANGELOG.md` 里留记录。

## 提交规范

Conventional Commits：

```
feat(rules): 增加 webfetch query 长度门控
fix(scanner): 零宽字符密度计算漏掉 U+2060
docs: 补充 Code Mode 的已知局限
test(corpus): 新增 4 条链式样本
```

## Pull Request

- 一个 PR 只做一件事；规则与语料可以放一起，但不要同时改规则和重构引擎；
- 描述里写清：**攻击场景 → 期望处置 → 实际处置 → 为什么不会误伤**；
- CI 必须绿；
- 涉及安全语义的改动（拦截/放行判定、脱敏、审计）需要维护者 review。

## 语言

- 代码、变量名、注释：英文；
- 文档、规则 `reason`、issue 模板：中文优先（面向中文用户），关键术语保留英文原文。

## 行为准则

参与本项目即表示同意 [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md)。

## 安全问题

**不要**在 issue 或 PR 里公开绕过手法，请走 [SECURITY.md](./SECURITY.md)。
