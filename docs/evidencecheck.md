# evidencecheck

模型引用的逐字原文与保全的证据正文比对,结论三态。移植自 ARTEX-Pro `evidence/quotes.go` 的 `checkEvidenceQuotes`(原作者 Autumn-27,来源许可 AGPL-3.0),去掉存储与流量快照层后成为纯函数;本仓随 4zrcin 以 AGPL-3.0 发布。

## 输入

- `Check(quote string, bodies []Body) (Result, error)`:单段引用。
- `CheckQuotes(quotes []string, bodies []Body) ([]Result, error)`:多段引用,结果与引用一一对应,上限 16 段(参考源上限,超限返回错误)。
- `Body{ID string, Text []byte}`:一段可比对的证据正文,带调用方给定的 ID;正文按原位字节比对,不复制。

## 引用提取(外壳侧)

`Extract(text string) []string`:从一段 markdown 里提取候选引用——只提围栏代码块(``` 与 ~~~,行内代码不提),按行;TrimSpace 后不足 8 rune 的不收;以 `…`、`...` 开头或结尾的行按省略标记跳过;块内去重;按出现顺序全局取前 16 段(与 CheckQuotes 上限一致)。未闭合的围栏照常提取其中的行——提取方不猜结尾在哪,核验结论自会说明。外壳的复核路径与报告校验共用这一个口径,不各写一份。

## 输出

- `Result`:单段结论。`Verdict` 为三态;`BodyID`、`Start`、`End` 仅在匹配时有意义,是命中的正文 ID 与匹配区域的字节偏移,`End` 不含,`Body.Text[Start:End]` 即命中片段。
- `Verdict` 封闭三态:
  - `VerdictNotChecked`(`not_checked`,零值):没有可比对正文,或引用本身不可核验(空白、短于 8 rune、长于 2048 rune)。
  - `VerdictUnmatched`(`unmatched`):有可比对正文但逐字节找不到。
  - `VerdictMatched`(`matched`):逐字定位到某段正文。

## 判定规则

- **逐字节原样比对,不归一化。** 参考源用 `bytes.Contains` 直接比对原始字节:大小写敏感,换行(`\n` 与 `\r\n`)、首尾空白、多字节 UTF-8 字符都按原始字节参与匹配。引用带的前导或尾随空白也原样参与匹配——参考源只用 `TrimSpace` 判空,不修剪参与比对的内容。
- **引用有效性沿用参考源窗口**:TrimSpace 后为空、短于 8 rune、长于 2048 rune 的引用不可核验,结论为 `VerdictNotChecked`。8 rune 下限是参考源的防误报规则:更短的引用几乎能在任何正文命中,核验不了什么。
- **多个正文按入参顺序扫描,第一个命中的胜出**,与参考源逐段 `Contains` 的行为一致。
- **正文列表非法返回错误**:ID 为空或重复时无法报告命中位置,返回 error 而不是结论。正文列表为空不是错误,对应 `VerdictNotChecked`。

## 与参考源的行为差异

参考源绑定数据库与流量快照,以下是其机制,移植时刻意不搬:

- 请求/响应方向(request/response)、流量用途(proof/verification)、URL scheme 校验、快照与流量的绑定查找——这些由外壳的证据台账决定,纯函数只收「带 ID 的正文」。
- 正文的存储读取、Content-Encoding 解压、正文大小上限(单段 4 MiB、累计 4 MiB)——那是存储读取层的职责;纯函数在调用方给定的字节切片上直接比对,不设大小上限。
- 整体三态汇总与中文 note 文案——参考源按 `unmatched > 0 → 未匹配;全部命中 → 匹配;否则未核验` 汇总多段结果;本包只出逐段结论,汇总由外壳的报告层自行实现。

## 已知限制

- 结论只回答「引用能否逐字定位」,不判断漏洞是否成立,不产生通过或拒绝;采信与否由读结论的模型和人决定。
- 逐字节比对意味着正文编码、空白差异(如全角空格、`\r\n` 与 `\n`)都会造成未匹配;这是参考源刻意保守的选择。
- 匹配只报第一个命中位置,不报同一正文内的多处命中。
