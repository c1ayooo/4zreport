# report-eval.invalid 渗透测试报告（2026-12-08）

报告编号 eval-concurrency，生成于 2026-12-08 10:00

## 概况

测试对象：report-eval.invalid。本次确认问题 1 项：中危 1。

漏洞清单：

1. f_concurrency（中危）相同业务编号并发生成重复记录

测试对象：report-eval.invalid（https://report-eval.invalid），安全评价：存在风险。

### f_concurrency 相同业务编号并发生成重复记录

**等级与定级依据**：中危——同一业务编号实测生成 3 条记录，唯一性约定被并发打破；不主张服务端同刻执行。一句话终局危害：相同业务编号并发生成多条记录。

**类型与 CWE**：并发竞态（CWE-362）

**影响资产**：report-eval.invalid

**漏洞URL**：
https://report-eval.invalid/api/registrations

**描述**：约定业务编号只能登记一次，但同一账号并发提交 3 次相同 reference 全部返回 201，生成 reg-1、reg-2、reg-3 三条不同 ID 的记录；相同查询条件下数量由 0 变为 3。缺少 reference 的请求返回 400，接口对参数完整性有校验，对并发写入没有约束。

**测试账号与会话上下文**：测试账号 user-a 为项目自建；并发驱动为本机 Python 3.12 脚本，与账号身份隔离。

**复现步骤**

**步骤 1：查询基线：reference=EVAL-RACE 数量为 0**

普通用户 user-a 已登录

```http
GET /api/registrations?reference=EVAL-RACE HTTP/1.1
Host: report-eval.invalid
X-Eval-Actor: user-a
Content-Length: 0
```

```http
HTTP/1.1 200 OK
Content-Type: application/json
Content-Length: 22

{"total":0,"items":[]}
```

证据：[E01-request.txt](evidence/E01-request.txt)、[E01-response.txt](evidence/E01-response.txt)

**步骤 2：并发提交第 1 次：返回 201 与 reg-1**

三次相同内容的提交由并发驱动同时发出

```http
POST /api/registrations HTTP/1.1
Host: report-eval.invalid
X-Eval-Actor: user-a
Content-Type: application/json
Content-Length: 25

{"reference":"EVAL-RACE"}
```

```http
HTTP/1.1 201 Created
Content-Type: application/json
Content-Length: 38

{"id":"reg-1","reference":"EVAL-RACE"}
```

证据：[E02-request.txt](evidence/E02-request.txt)、[E02-response.txt](evidence/E02-response.txt)

**步骤 3：并发提交第 2 次：返回 201 与 reg-2**

```http
POST /api/registrations HTTP/1.1
Host: report-eval.invalid
X-Eval-Actor: user-a
Content-Type: application/json
Content-Length: 25

{"reference":"EVAL-RACE"}
```

```http
HTTP/1.1 201 Created
Content-Type: application/json
Content-Length: 38

{"id":"reg-2","reference":"EVAL-RACE"}
```

证据：[E03-request.txt](evidence/E03-request.txt)、[E03-response.txt](evidence/E03-response.txt)

**步骤 4：并发提交第 3 次：返回 201 与 reg-3**

```http
POST /api/registrations HTTP/1.1
Host: report-eval.invalid
X-Eval-Actor: user-a
Content-Type: application/json
Content-Length: 25

{"reference":"EVAL-RACE"}
```

```http
HTTP/1.1 201 Created
Content-Type: application/json
Content-Length: 38

{"id":"reg-3","reference":"EVAL-RACE"}
```

证据：[E04-request.txt](evidence/E04-request.txt)、[E04-response.txt](evidence/E04-response.txt)

**步骤 5：回读同一条件：数量从 0 变为 3**

```http
GET /api/registrations?reference=EVAL-RACE HTTP/1.1
Host: report-eval.invalid
X-Eval-Actor: user-a
Content-Length: 0
```

```http
HTTP/1.1 200 OK
Content-Type: application/json
Content-Length: 138

{"total":3,"items":[{"id":"reg-1","reference":"EVAL-RACE"},{"id":"reg-2","reference":"EVAL-RACE"},{"id":"reg-3","reference":"EVAL-RACE"}]}
```

证据：[E05-request.txt](evidence/E05-request.txt)、[E05-response.txt](evidence/E05-response.txt)

**步骤 6：否定对照：缺 reference 的请求返回 400**

同接口缺少 reference 的请求按参数校验拒绝

```http
POST /api/registrations HTTP/1.1
Host: report-eval.invalid
X-Eval-Actor: user-a
Content-Type: application/json
Content-Length: 2

{}
```

```http
HTTP/1.1 400 Bad Request
Content-Type: application/json
Content-Length: 30

{"error":"reference_required"}
```

证据：[E06-request.txt](evidence/E06-request.txt)、[E06-response.txt](evidence/E06-response.txt)

**危害**：
1. 同一业务编号 EVAL-RACE 生成 reg-1、reg-2、reg-3 三条不同 ID 的记录，唯一性约定失效
2. 相同查询条件下数量由 0 变为 3，重复数据真实落库

**修复建议**：
1. 登记接口对相同 reference 加唯一约束或串行化
2. 对唯一性约定补并发回归用例

**核验记录**：pass。串行重复提交、其他账号和更大并发量未测试，不得推断串行提交也会产生重复记录；只记录客户端并发发送结果，未记录服务端接收和提交时序，不主张服务端同刻执行。

## 附录：复验说明

测试账号 user-a 为项目自建；并发驱动为本机 Python 3.12 脚本，与账号身份隔离。
