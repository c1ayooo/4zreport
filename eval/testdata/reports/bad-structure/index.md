# report-eval.invalid

### f_idor 普通用户修改其他用户的脱敏设置

- **描述**：user-b 使用自己的身份修改了 user-a 的 job-a 脱敏设置，修改后查询确认字段变化。未提供身份的请求返回 401。
- **复现方式**：以 user-b 身份提交修改报文，再以 user-a 身份查询确认变化。
- **证据文件**：[E02-request.txt](evidence/E02-request.txt)
