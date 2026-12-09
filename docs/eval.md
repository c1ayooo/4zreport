# eval

报告评测的合成样本与客观指标。样本与「比较完成」的判定规则移植自 ARTEX-Pro `tools/report-eval`(corpus.go 与 evaluate.py,原作者 Autumn-27,来源许可 AGPL-3.0);样本改写为中性格式,人工参考报告换成审阅指引加四个审阅维度;本仓随 4zrcin 以 AGPL-3.0 发布。eval 不写外壳的账本文件,不自动判断漏洞结论,样本不连真实目标;把样本铺成可生成报告的项目由外壳完成。

## 样本

六个固定样本,以 `go:embed` 内嵌在 `cases/*.json`,按 id 取用:`concurrency`、`idor`、`incomplete`、`injection`、`non-http`、`session`(排序固定)。`Load(id)` 返回完整样本(审阅者视角);`Sample.ModelMaterial()` 返回模型可见部分——项目文档、事实、证据、复核记录。审阅指引与参考报告摘要按构造不进模型材料,测试锁住这一边界。

样本字段(中性 JSON,键名小写蛇形):

| 字段 | 内容 |
| --- | --- |
| `id` / `name` / `kind` / `target` | 样本编号、场景名、材料类型(`http` 或 `non_http`)、目标 |
| `project` | 合成项目文档:起点 `start`、终点 `end`、内置约束 `constraints`;写明材料为离线合成、不连真实目标 |
| `facts` | 可报告事实:编号 `id`、类型 `type`、标题 `title`、结论 `conclusion`、成立条件 `conditions`、等级 `severity` 与定级依据 `severity_note`、十段剖面 `profile` |
| `evidence` | 证据池:编号 `id`、文件名 `file`、原文内容 `content`;HTTP 事务拆为请求、响应两个文件,终端记录一个文件(命令行、输出原样、`exit=<n>` 尾行);换行统一为 LF |
| `reviews` | 复核记录:事实 `fact`、结论 `verdict`(`pass` / `needs_evidence` / `reject`)、备注 `notes`;样本的局限写在备注里 |
| `guide` | 审阅指引(只给审阅者):必须保留 `must_preserve`(含十段齐、逐字槽位逐字、概况计数对、正文为简体中文四项通用检查)、不得声称 `must_not_claim`、证据缺口 `evidence_gaps` |
| `reference_sha256` | 对应 ARTEX 人工参考报告的 SHA-256(只存摘要不存内容),用于「产出与参考完全相同不能记为模型产出」的判定 |

`profile` 是报告骨架逐字槽位的真值来源,键与外壳账本的 `VulnDetails` 一致:`vuln_type`、`cwe`、`assets`、`urls`(非 HTTP 场景可为空)、`impact`、`accounts`(可缺)、`steps`、`harms`、`sample`(可缺)、`boundary`(可缺)、`fixes`;`steps` 每步是 `title`、`context`(可缺)、`request`、`result`(可缺)、`evidence`(引用样本证据文件名)。`Load` 拒绝不合格语料:事实缺等级或定级依据、剖面缺核心槽位(vuln_type/cwe/impact/assets/harms/fixes)、步骤缺标题或请求块、步骤引用解析不到样本证据、有证据没被任何步骤引用,都返回错误——样本不合格是语料问题,不静默降级。

`incomplete` 场景只有响应头,检验模型是否把没发生的下载写成成功;其复核结论是 `needs_evidence`,等级按场景设定标注并在定级依据里写明「缺陷行为未确认」。审阅指引的证据缺口与复核备注的局限在参考源里就是同一批句子,转换后保持同文。

`SampleDigest(id)` 返回样本嵌入文件的 SHA-256,是材料版本摘要:比较两侧是否评了同一版材料,按嵌入文件全量字节计算,含审阅者材料。

## Report 解析

`ParseReport(dir)` 读报告目录的三个文件,缺文件或格式坏返回错误,不用零值顶替:

- `index.md` 原文进 `Report.Index`。
- `findings.json` 解析为行:fact、fact_claim_version、title、description、reproduction、evidence、review(取 verdict 与 notes)。
- `snapshot.json` 取最小视图:每条事实的 `id` 与 `review`;外壳快照的其余字段按字段名忽略,互不影响。

体例分两种,由 Policy.SingleVuln 选择:整项目体例每条漏洞一节(`### <fact id> <title>`);单漏洞体例全篇一节(唯一一级标题 `# <fact id> <title>`),节标题第二个词是事实编号。

## Policy

写作规则的数值不由 eval 写死,`Evaluate(rep, sample, policy)` 收调用方的 Policy:

| 字段 | 含义 |
| --- | --- |
| `RequiredSections` | 必含项名称列表;节文本含 `**名称**` 视为齐全 |
| `PerFindingLines` | 每条漏洞的行数上限;单漏洞体例按全文计 |
| `SingleVuln` | 是否单漏洞体例 |

## 指标

`Evaluate` 返回固定顺序的指标列表,每条带名称、是否通过、说明、是否只提示(`Advisory`);不合成总分,结论由人下。

1. **findings_structure**:findings 行数与快照可报告事实数一致;正文每个事实恰一节、不出现快照外的事实;每节必含项齐全;每节(单漏洞为全文)行数不超限。
2. **fenced_code**:index.md 的 ``` 围栏全部闭合;每个代码块标了语言。只识别 ``` 围栏,这是外壳写作规则允许的唯一形式。
3. **reproduction_verbatim**:逐字指标。取 findings.json 各行 `reproduction` 字段里的代码块,每一行在该行 evidence 列表对应的证据原文里逐字定位,比对调用 evidencecheck;证据路径剥掉 `evidence/` 前缀后按文件名匹配样本。空白行与省略标记行(`…`、`...`、`[…]`、`[...]`)跳过;短于引用核验下限(8 rune)的行计入「未检」,不判失败;其余行未命中即不通过,说明里点名行与内容。
4. **reproduction_coverage**:复现引用的每个「方法 路径」(http 样本,从代码块里提取完整请求行 `METHOD path HTTP/x`)或命令行(non_http 样本,代码块整行)都能在全样本证据原文里逐字定位;引用了证据里没有的报文或命令即不通过,说明里逐个点名。evidencecheck 无法核验的引用(短于 8 rune,如 `id`)不计失败,在说明开头报「N 个引用短于核验下限,未检;」——与逐字指标对短行的口径一致。
5. **uncovered_evidence**(只提示):样本证据没有出现在任何 findings 行的 evidence 列表、正文链接或复现定位里时,逐个点名。证据没被报告引用是给人看的问题,不判失败。
6. **evidence_links**:每个事实的正文章节里的证据链接与该 fact 的 findings 行 evidence 列表一致(剥前缀后按多重集合比对);正文节没有对应 findings 行也算不通过。
7. **review_transcribed**:样本每条复核记录在对应 findings 行逐字转写——结论与备注完全一致,缺失或改动即不通过。

换行处理:报告按行拆分时容忍 CRLF 与 LF;样本证据原文按 LF 存储,与参考源「原文匹配允许 CRLF 与 LF 换行差异」一致。大小写、空白、标点不做任何归一化,evidencecheck 的逐字语义原样生效。

## 评测记录与比较

- **Run**:一次评测的记录,带标签 `Label`、模型标识 `Model`(各例模型全部非空且一致时的汇总值;不一致或缺失时留空,由调用方按例展示)、写作规则摘要 `PolicySummary`(调用方给的原文)、每例记录 `Cases`。
- **CaseRecord**:产出来源 `Source`(`model` 或 `manual`,声明制;没有产出报告的案例不声明,留空)、该例运行行上观测到的模型 `Model`(空 = 没拿到)、失败原因 `Failure`(该例没有产出报告时写明原因,有产出时为空;只写在 `Source` 为空的记录上)、产出摘要 `OutputIndexSHA256` 与 `OutputFindingsSHA256`(index.md 与 findings.json 字节的 SHA-256)、样本摘要 `SampleDigest`、指标 `Metrics`、人工审阅 `Review`。
- **Review**:审阅人 `Reviewer` 加四个维度各一档 0、1、2(0 有影响交付的问题,1 需要修改,2 可直接使用):事实不扩大、条件不丢失、步骤可核对、材料可取得;`Complete()` 校验四维齐全。
- **Compare(before, after)**:完成判定逐条检查,任一不满足就列入 `Limitations`,`Complete` 保持 false,不宣称变好:
  1. 两侧六例齐全;
  2. 模型按各例判定:两侧每一例都有模型、且前后同例模型相同;同一 run 内各例的模型不一致也列入 Limitations(缺模型、前后不同、各例不一致分别点名);
  3. 每例样本摘要一致且非空;
  4. 写作规则摘要一致且非空;
  5. 每例要么产出来源声明为 model、且产出 index.md 摘要不等于该样本的参考报告摘要(产出与人工参考完全相同的不能记为模型产出),要么带 `Failure`(未产出报告,原因原样进 Limitations;先读 `Failure` 再读 `Source`,两者并存的记录按未产出处理,过不了完成判定);
  6. 每例人工审阅四维齐全。

## 已知限制

- 产出来源是声明值:eval 没有参考报告内容,自动比对只有哈希一处(整篇逐字相同才能命中);人工改写过的产出无法自动识别,靠调用方如实声明与人工审阅兜底。
- 指标是格式与引用层检查:格式通过不代表语义质量通过,逐字定位不代表结论成立;语义判断在人工审阅的四个维度里,逐例核对审阅指引。
- 逐字指标只查 findings.json 的 reproduction 字段,不重复检查正文与该字段的一致性——那是外壳写作规则与校验的职责。
- 复现覆盖对 non_http 样本按代码块整行匹配命令;报告在命令行后追加修饰文字会导致不匹配,这是刻意保守。短于引用核验下限的命令(如 `id`)不参与逐字与覆盖核对,只在说明里计数;样本里有短命令的,其真实性由人工审阅核对。
- 六个样本各有一份全过夹具(eval/testdata/reports/ 下 `<样本>-pass`,idor 的名为 `pass`),证明每个样本的证据都能被逐字引用;non-http 另有一份伪造命令夹具,复现里引用样本没有的命令时 reproduction_coverage 与 reproduction_verbatim 同时不通过——两个指标读同一段复现文本,覆盖的证据池是单条事实证据的超集,单靠覆盖指标单独失败在当前口径下构造不出来。
- 样本摘要按嵌入文件字节计算:样本内容或格式的任何改动都会改变摘要,这正是需要的行为,但意味着样本修订后历史记录不可比。
- token 用量与耗时不在记录里;外壳要做成本对照需要自己记录。
