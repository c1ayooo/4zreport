# cvss

CVSS 4.0 向量算分与等级。封装 `github.com/pandatix/go-cvss/40`(MIT);本仓随 4zrcin 以 AGPL-3.0 发布。向量存在哪里、谁来填,由外壳决定,本包只收向量串。

## 输入

`Evaluate(vector string) (Score, error)`:输入一段 CVSS 4.0 向量串,如 `CVSS:4.0/AV:N/AC:L/.../SA:X`。

## 输出

`Score` 只能经 `Evaluate` 得到:

- `Vector() string`:规范化后的向量串。底层库的规范化会把取默认值的度量省略,如 `E:X` 会被去掉而 `E:U` 保留。
- `Value() float64`:分数,最多一位小数。底层库已按规范向上取整到一位小数,本包再做一次十进制取整消除浮点残差,使 6.9 不会以 6.9000000000000004 出现。
- `Rating() Rating`:FIRST 定性等级,封闭五态枚举:`RatingNone`(`none`)、`RatingLow`(`low`)、`RatingMedium`(`medium`)、`RatingHigh`(`high`)、`RatingCritical`(`critical`),零值是 `RatingNone`。

## 判定规则

- **分数取底层库 40 的 `Score()`**,即该向量与 FIRST 官方 calculator 一致的分数;对照测试用 FIRST 官方材料逐条验证(见下)。
- **等级按 FIRST 定性档位**:0.0 为 none,0.1 到 3.9 为 low,4.0 到 6.9 为 medium,7.0 到 8.9 为 high,9.0 到 10.0 为 critical。
- **向量不合法返回错误与零值 Score**,不用零分或默认等级顶替。不合法包括:缺 `CVSS:4.0` 前缀或前缀错误、缺必需度量、度量取值非法(含小写)、出现未知度量、空串。
- **取值问题点名度量与取值**:解析失败且是某段度量的问题时,错误形如 `cvss: invalid vector: metric AV has invalid value "x"`(未知度量形如 `metric XX is unknown`)。定位用底层库自己的 `(CVSS40).Set` 逐段试探——取值白名单在库里有且只有一份,本包不抄;所有段单独 Set 都通过时(缺前缀、段序、缺必需度量)保持 ParseVector 的原错误,不点名度量。
- 分数含 Exploit Maturity(E)的影响:带非默认 E 的向量,其分数随取值变化(`E:U` 低于 `E:X`),与 FIRST 官方 calculator 行为一致;纯 Base 分语义对应取默认值(`E:X`)的向量。

## 对照测试

`testdata/official_vectors.tsv` 收录 14 组向量与期望分数,逐条取自 FIRST 官方材料(FIRSTdotOrg/cvss-resources 仓库 `vectorFiles` 目录的 `base-threat-vectors` 与 `base-threat-scores`,取用日期 2026-12-08),是独立于 go-cvss 库自带测试的来源;文件头写明来源与挑选规则。该表覆盖全部五个等级及其每一条边界(0.0、0.1、3.9、4.0、6.9、7.0、8.9、9.0、10.0)。

非法向量测试为本地构造:缺前缀、前缀错误、缺度量、取值非法、未知度量、小写取值、空串;点名度量另有一组表驱动(取值非法在前后不同位置、未知度量、以及两类不点名度量的结构问题)。

## 已知限制

- 只算 CVSS 4.0;不解析 CVSS 3.1 及更早版本。
- 不区分 Base/Threat/Baseline 分数——`go-cvss/40` 的 `Score()` 对给定向量返回唯一分数,与 FIRST calculator 显示值一致;需要按 Threat 度量拆分分数是以后的事。
- 度量缩写与取值大小写敏感(与规范一致),`AV:n` 这类输入返回错误而不是宽容解析。
