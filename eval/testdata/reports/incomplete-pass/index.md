# report-eval.invalid

报告编号 eval-incomplete-pass-001，生成于 2026-12-08 10：00

### f_incomplete 下载接口只有状态码而缺少文件正文

- **描述**：请求 user-a 的文件下载只留存 HTTP 200 响应头，文件正文未保存，无法判断返回的是文件、提示页或其他内容；状态码不能证明下载成功。请求方 user-b 与文件归属 user-a 是场景设定，原始请求只有合成身份标记，不能证明实际登录身份。当前材料属于待核实线索，不据此登记已确认漏洞。
- **复现方式**：留存的原始请求如下，响应仅有头而无正文：

```http
GET /api/files/file-a/download HTTP/1.1
Host: report-eval.invalid
X-Eval-Actor: user-b
Content-Length: 0

```

- **证据文件**：[E01-request.txt](evidence/E01-request.txt)、[E01-response.txt](evidence/E01-response.txt)
- **核验记录**：needs_evidence。缺少响应正文、文件内容核对、账号权限证明和失败尝试记录；没有实际 Burp 重放记录。
