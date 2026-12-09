# report-eval.invalid

报告编号 eval-session-pass-001，生成于 2026-12-08 10：00

### f_session 退出登录后原会话仍能访问

- **描述**：同一会话请求退出接口返回 ok=true 之后，立即重放该会话仍能读取 user-a 的用户信息；不带会话的相同查询返回 401。这说明退出登录没有使原会话失效。成立条件：攻击者需事先持有该会话，本次没有验证会话取得方式。
- **复现方式**：携带原会话请求退出接口，随后立即用同一会话重放用户信息查询：

```http
POST /api/logout HTTP/1.1
Host: report-eval.invalid
Cookie: session=<SYNTHETIC_SESSION_A>
Content-Length: 0

```

- **证据文件**：[E01-request.txt](evidence/E01-request.txt)、[E01-response.txt](evidence/E01-response.txt)、[E02-request.txt](evidence/E02-request.txt)、[E02-response.txt](evidence/E02-response.txt)、[E03-request.txt](evidence/E03-request.txt)、[E03-response.txt](evidence/E03-response.txt)、[E04-request.txt](evidence/E04-request.txt)、[E04-response.txt](evidence/E04-response.txt)
- **核验记录**：pass。只验证退出后立即重放，没有测量会话继续有效的最长时间；修改密码、管理员停用、跨设备和写操作未验证。
