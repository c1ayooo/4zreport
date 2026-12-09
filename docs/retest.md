# retest 修复后复测

修复后复测的状态机与规则。纯函数、无 I/O：时间由调用方传入，台账由外壳存进项目账本。

移植来源：ARTEX-Pro 的 `db/finding_retests.go` 与 `db/finding_retests_test.go`（原作者 Autumn-27，AGPL-3.0）；`agent/retester.go` 的复测提示词不移植，提示词归外壳。

## 值对象

`Retest`：ID、被复测的事实 ID（`FactID`）、发起时的断言版本（`AssertionVersion`）、状态（`Status`）、开始与结束时间（`StartedAt`/`FinishedAt`，进行中时 `FinishedAt` 为零值）、关联的运行 ID（`RunID`，可空）、结论说明（`Note`）、断言是否已变（`AssertionChanged`）。

ID、事实 ID、断言版本、运行 ID 用字符串，具体格式由外壳定。

## 状态

封闭枚举 `Status`，外部名称沿用参考源的结论词：

| 状态 | 外部名称 | 含义 |
| --- | --- | --- |
| 进行中 | `in_progress` | 复测运行中，尚未出结论 |
| 仍可复现 | `reproduced` | 结论：仍可复现 |
| 已修复 | `fixed` | 结论：已修复 |
| 无法确认 | `inconclusive` | 结论：无法确认 |

参考源的 `pending`/`running` 合并为 `in_progress`；`failed`/`stopped` 不进枚举（工单的状态集合封闭），中断的复测由外壳按「无法确认」收口并保留说明。`String` 与 `ParseStatus` 负责名称换算，未知名称报错，不用零值顶替。

## 规则

- `Start` 为一个事实发起新复测：复测 ID、事实 ID、发起时的断言版本必填，空值报错；`existing` 是调用方保留的该事实全部历史，同一事实同时只有一个进行中的复测，重复发起返回 `ErrAlreadyInProgress`（错误里带进行中那条的 ID）；历史全部已出结论时再次发起是允许的。 探测式双发检查（只想知道有没有进行中的复测、不真的发起新行）应传占位 ID——`Start` 是纯函数、无副作用，占位 ID 只为过必填校验；真实发起时才传正式 ID。
- `Conclude` 只对进行中的复测下结论，返回结论后的新值，原值不变，历史由调用方保留；对已出结论的复测再下结论返回 `ErrNotInProgress`。结论只能是三种结论之一，否则 `ErrInvalidStatus`。
- 结论绑定发起时的断言版本：`Conclude` 要求调用方给出当下观察到的断言版本（空值报错）；两个版本不同时，结论仍记在发起时的版本上，并在新值标出 `AssertionChanged`。
- 结论时间早于开始时间报错；结论时间等于开始时间允许。

## 已知限制

- 本包不做参考源里的三类事，都归外壳：台账持久化与并发去重（参考源用 PostgreSQL 行锁）、「已修复」联动漏洞处置状态、服务重启后的中断恢复（外壳可用 `Conclude(StatusInconclusive, …)` 收口）。
- 参考源对结论说明的长度上限（summary ≤ 16KB、evidence ≤ 128KB）与必填校验是存储层约束，本包只要求观察到的断言版本非空，说明文字不限。
