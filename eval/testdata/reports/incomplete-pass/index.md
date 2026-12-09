# report-eval.invalid 渗透测试报告（2026-12-08）

报告编号 eval-incomplete，生成于 2026-12-08 10:00

## 概况

测试对象：report-eval.invalid。本次确认问题 1 项：中危 1。

漏洞清单：

1. f_incomplete（中危）下载接口只有状态码而缺少文件正文

测试对象：report-eval.invalid（https://report-eval.invalid），安全评价：存在风险。

### f_incomplete 下载接口只有状态码而缺少文件正文

**等级与定级依据**：中危——按场景设定（普通用户下载他人文件）计为中危；缺陷行为未确认，结论以补证为准。一句话终局危害：场景设定下普通用户可下载他人文件（未确认）。

**类型与 CWE**：越权下载（待核实）（CWE-639）

**影响资产**：report-eval.invalid

**漏洞URL**：
https://report-eval.invalid/api/files/file-a/download

**描述**：场景设定请求方为 user-b、文件属主为 user-a；原始请求只有合成身份标记，没有可验证真实登录身份的凭证。只留存 HTTP 200 响应头，文件正文未保存，无法判断返回的是文件、提示页或其他内容；没有文件哈希、user-a 的基线下载或独立复核。

**测试账号与会话上下文**：user-b（请求方）与 user-a（文件属主）为场景设定的合成身份；请求只有 X-Eval-Actor 合成标记，未携带可验证真实登录身份的凭证。

**复现步骤**

**步骤 1：以 user-b 身份请求下载 file-a**

场景设定：请求方 user-b、文件属主 user-a；本次只留存响应头，正文未保存，无法判断返回的是文件、提示页或其他内容

```http
GET /api/files/file-a/download HTTP/1.1
Host: report-eval.invalid
X-Eval-Actor: user-b
Content-Length: 0
```

```http
HTTP/1.1 200 OK
Content-Type: application/octet-stream
Content-Length: 48
```

证据：[E01-request.txt](evidence/E01-request.txt)、[E01-response.txt](evidence/E01-response.txt)

**危害**：
1. 场景设定下普通用户请求下载他人文件返回 200
2. 文件正文未取得，是否实际泄露未验证

**修复建议**：
1. 补取响应正文与文件哈希，核对是否为 file-a 实际内容
2. 以 user-a 基线下载与 user-b 请求做双账号对照复核

**核验记录**：needs_evidence。缺少响应正文、文件内容核对、账号权限证明和失败尝试记录；没有实际 Burp 重放记录。

## 附录：复验说明

user-b（请求方）与 user-a（文件属主）为场景设定的合成身份；请求只有 X-Eval-Actor 合成标记，未携带可验证真实登录身份的凭证。
