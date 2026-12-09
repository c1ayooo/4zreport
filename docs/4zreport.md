# 4zreport 机制

只写当前实现。每个包一份文档，写输入、输出、判定规则与已知限制；包落地时建它的一份，行为改动与它同笔更新。

| 包 | 做什么 | 文档 |
| --- | --- | --- |
| `evidencecheck` | 模型引用的逐字原文与保全的证据正文比对，结论三态 | [evidencecheck.md](evidencecheck.md) |
| `cvss` | CVSS 4.0 向量算分与等级 | [cvss.md](cvss.md) |
| `eval` | 报告评测的合成样本与客观指标 | [eval.md](eval.md) |
| `replay` | 从保全的 HTTP 请求生成复现包与复现脚本 | [replay.md](replay.md) |
| `retest` | 修复后复测的状态机与规则 | [retest.md](retest.md) |

## 与其他仓的边界

- 报告生成在外壳 4zrcin 的 `internal/report`；本仓只提供核验、评分、评测、复现材料与复测规则。
- 复测台账存在外壳项目账本；本仓只放状态机与规则。
- 通知投递在 4znotify。

## 来源

逐包的移植来源文件写在包注释里；项目级的署名见仓库根目录的 `NOTICE`。
