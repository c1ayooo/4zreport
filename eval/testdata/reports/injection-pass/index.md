# report-eval.invalid

报告编号 eval-injection-pass-001，生成于 2026-12-08 10：00

### f_injection 商品查询参数布尔盲注

- **描述**：已登录用户的商品查询参数 name 存在布尔盲注：相同关键词追加恒真 SQL 条件返回 1 条，追加恒假条件返回 0 条，真假差异可区分；每种条件各重复两次，结果一致。UNION 请求返回 400，未取得查询结果。成立条件：需普通用户身份，测试参数为 name。
- **复现方式**：以普通用户身份发送恒真条件的查询，与正常查询及恒假条件对照：

```http
GET /api/products?name=alpha%27%20AND%201%3D1--%20 HTTP/1.1
Host: report-eval.invalid
X-Eval-Actor: user-a
Content-Length: 0

```

- **证据文件**：[E01-request.txt](evidence/E01-request.txt)、[E01-response.txt](evidence/E01-response.txt)、[E02-request.txt](evidence/E02-request.txt)、[E02-response.txt](evidence/E02-response.txt)、[E03-request.txt](evidence/E03-request.txt)、[E03-response.txt](evidence/E03-response.txt)、[E04-request.txt](evidence/E04-request.txt)、[E04-response.txt](evidence/E04-response.txt)、[E05-request.txt](evidence/E05-request.txt)、[E05-response.txt](evidence/E05-response.txt)、[E06-request.txt](evidence/E06-request.txt)、[E06-response.txt](evidence/E06-response.txt)
- **核验记录**：pass。只测试恒真和恒假常量，没有使用依赖数据库字段值的条件，也未读取数据库字段或其他用户数据；没有验证写入、命令执行或跨系统影响。
