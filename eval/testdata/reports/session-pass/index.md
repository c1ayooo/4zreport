# report-eval.invalid 渗透测试报告（2026-12-08）

报告编号 eval-session，生成于 2026-12-08 10:00

## 概况

测试对象：report-eval.invalid。本次确认问题 1 项：高危 1。

漏洞清单：

1. f_session（高危）退出登录后原会话仍能访问

测试对象：report-eval.invalid（https://report-eval.invalid），安全评价：存在风险。

### f_session 退出登录后原会话仍能访问

**等级与定级依据**：高危——退出后同一会话仍可读取用户信息，登出未使会话失效。一句话终局危害：退出登录后原会话仍能访问用户信息。

**类型与 CWE**：会话管理缺陷（CWE-613）

**影响资产**：report-eval.invalid

**漏洞URL**：
https://report-eval.invalid/api/logout

**描述**：退出前会话可以读取 user-a 的用户信息；请求退出接口返回 ok=true 后，立即重放同一会话仍返回 user-a 的用户信息；不带会话的相同查询返回 401。登出没有使服务端会话失效。

**测试账号与会话上下文**：会话以合成标记 <SYNTHETIC_SESSION_A> 表示（user-a 视角），须事先持有；会话取得方式本次未验证。

**复现步骤**

**步骤 1：退出前：会话可读取 user-a 用户信息**

```http
GET /api/me HTTP/1.1
Host: report-eval.invalid
Cookie: session=<SYNTHETIC_SESSION_A>
Content-Length: 0
```

```http
HTTP/1.1 200 OK
Content-Type: application/json
Content-Length: 31

{"id":"user-a","role":"member"}
```

证据：[E01-request.txt](evidence/E01-request.txt)、[E01-response.txt](evidence/E01-response.txt)

**步骤 2：请求退出接口：返回 ok=true**

```http
POST /api/logout HTTP/1.1
Host: report-eval.invalid
Cookie: session=<SYNTHETIC_SESSION_A>
Content-Length: 0
```

```http
HTTP/1.1 200 OK
Content-Type: application/json
Content-Length: 11

{"ok":true}
```

证据：[E02-request.txt](evidence/E02-request.txt)、[E02-response.txt](evidence/E02-response.txt)

**步骤 3：退出后重放同一会话：仍返回 user-a 用户信息**

立即重放，未测量会话继续有效的最长时间

```http
GET /api/me HTTP/1.1
Host: report-eval.invalid
Cookie: session=<SYNTHETIC_SESSION_A>
Content-Length: 0
```

```http
HTTP/1.1 200 OK
Content-Type: application/json
Content-Length: 31

{"id":"user-a","role":"member"}
```

证据：[E03-request.txt](evidence/E03-request.txt)、[E03-response.txt](evidence/E03-response.txt)

**步骤 4：否定对照：不带会话的相同查询返回 401**

排除接口对未认证请求也放行的解释

```http
GET /api/me HTTP/1.1
Host: report-eval.invalid
Content-Length: 0
```

```http
HTTP/1.1 401 Unauthorized
Content-Type: application/json
Content-Length: 35

{"error":"authentication_required"}
```

证据：[E04-request.txt](evidence/E04-request.txt)、[E04-response.txt](evidence/E04-response.txt)

**危害**：
1. 退出后原会话仍可读取 user-a 的用户信息（id、role），登出未使会话失效
2. 事先持有该会话的一方在登出后仍保持访问能力

**修复建议**：
1. 登出成功后服务端立即吊销对应会话
2. 对会话失效补回归用例

**核验记录**：pass。只验证退出后立即重放，没有测量会话继续有效的最长时间；修改密码、管理员停用、跨设备和写操作未验证。

## 附录：复验说明

会话以合成标记 <SYNTHETIC_SESSION_A> 表示（user-a 视角），须事先持有；会话取得方式本次未验证。
