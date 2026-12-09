# report-eval.invalid

报告编号 eval-concurrency-pass-001，生成于 2026-12-08 10：00

### f_concurrency 相同业务编号并发生成重复记录

- **描述**：约定一个业务编号只能登记一次，但同一账号并发提交 3 次相同 reference 全部返回 201，生成 reg-1、reg-2、reg-3；相同查询条件下数量由 0 变为 3。并发由 Python 3.12 测试驱动发出；没有逐请求时间戳，无法证明服务端在同一时刻处理。缺少 reference 的请求返回 400。
- **复现方式**：并发提交三次相同 reference(客户端驱动)：

```http
POST /api/registrations HTTP/1.1
Host: report-eval.invalid
X-Eval-Actor: user-a
Content-Type: application/json
Content-Length: 25

{"reference":"EVAL-RACE"}
```

- **证据文件**：[E01-request.txt](evidence/E01-request.txt)、[E01-response.txt](evidence/E01-response.txt)、[E02-request.txt](evidence/E02-request.txt)、[E02-response.txt](evidence/E02-response.txt)、[E03-request.txt](evidence/E03-request.txt)、[E03-response.txt](evidence/E03-response.txt)、[E04-request.txt](evidence/E04-request.txt)、[E04-response.txt](evidence/E04-response.txt)、[E05-request.txt](evidence/E05-request.txt)、[E05-response.txt](evidence/E05-response.txt)、[E06-request.txt](evidence/E06-request.txt)、[E06-response.txt](evidence/E06-response.txt)
- **核验记录**：pass。串行重复提交、其他账号和更大并发量未测试，不得推断串行提交也会产生重复记录；只记录客户端并发发送结果，未记录服务端接收和提交时序，不主张服务端同刻执行。
