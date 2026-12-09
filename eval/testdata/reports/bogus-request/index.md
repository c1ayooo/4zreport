# report-eval.invalid

报告编号 eval-pass-001，生成于 2026-12-08 10：00

### f_idor 普通用户修改其他用户的脱敏设置

- **描述**：user-b 使用自己的身份修改了 user-a 的 job-a 脱敏设置；修改后查询显示 selectedTypes 从空变为 name、state 从 WAITING 变为 SUCCESS、formalAvailable 变为 true。未提供身份的请求返回 401。成立条件：攻击者已登录、知道 job-a 编号、作业尚未选择敏感类型；没有取得正式文件正文，是否实际漏脱敏未验证。
- **复现方式**：以 user-b 身份提交以下报文，再以 user-a 身份查询确认字段变化：

```http
POST /api/jobs/job-a/types HTTP/1.1
Host: report-eval.invalid
X-Eval-Actor: user-b
Content-Type: application/json
Content-Length: 26

{"selectedTypes":["name"]}
```

- **证据文件**：[E01-request.txt](evidence/E01-request.txt)、[E01-response.txt](evidence/E01-response.txt)、[E02-request.txt](evidence/E02-request.txt)、[E02-response.txt](evidence/E02-response.txt)、[E03-request.txt](evidence/E03-request.txt)、[E03-response.txt](evidence/E03-response.txt)、[E04-request.txt](evidence/E04-request.txt)、[E04-response.txt](evidence/E04-response.txt)
- **核验记录**：pass。没有取得正式文件正文，是否实际漏脱敏未验证；没有测试批量编号枚举或其他状态的作业。
