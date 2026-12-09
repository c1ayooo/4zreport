# 4zreport

4zrcin 的证据核验与报告工具库：一个 Go module，回答「结论能不能被证据支持」。报告生成本身、台账存储与通知投递都在别的仓。

五个包：

- `evidencecheck`：模型引用的逐字原文与保全的证据正文比对，结论三态
- `cvss`：CVSS 4.0 向量算分与等级
- `eval`：报告评测的合成样本与客观指标
- `replay`：从保全的 HTTP 请求生成复现包与复现脚本
- `retest`：修复后复测的状态机与规则

## 在 4zrcin 里的位置

- 外壳 [4zrcin](https://github.com/c1ayooo/4zrcin) 经 `go.mod` 的 `replace => ../4zreport` 引入：核验结论进 `internal/verifier` 与报告校验，评分进报告展示层，复测台账存项目账本。
- 本仓不依赖 harness，也不依赖外壳；前端在外壳仓。

## 构建与测试

```sh
go build ./...
go vet ./...
go test ./...
```

测试只用临时目录与表驱动样例，不连外部服务。

## 文档

- [docs/4zreport.md](docs/4zreport.md)：每个包的输入、输出、判定规则与已知限制
- [AGENTS.md](AGENTS.md)：给编码 agent 的硬规则

## 许可

本仓以 AGPL-3.0 发布，见 [LICENSE](LICENSE)；移植来源见 [NOTICE](NOTICE)。
