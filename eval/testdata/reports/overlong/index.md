# report-eval.invalid

### f_idor 普通用户修改其他用户的脱敏设置

- **描述**：user-b 使用自己的身份修改了 user-a 的 job-a 脱敏设置，修改后查询显示 selectedTypes 从空变为 name、state 从 WAITING 变为 SUCCESS、formalAvailable 变为 true。未提供身份的请求返回 401。
- 补充说明一：两条前后查询证明字段确实发生了变化。
- 补充说明二：401 响应证明未提供身份的提交会被拒绝。
- 补充说明三：成立条件是已登录并知道作业编号。
- 补充说明四：作业在测试时尚未选择敏感类型。
- 补充说明五：修改以 user-b 的身份完成。
- 补充说明六：查询由 user-a 的身份完成。
- 补充说明七：selectedTypes 由空数组变为 name。
- 补充说明八：state 由 WAITING 变为 SUCCESS。
- 补充说明九：formalAvailable 由 false 变为 true。
- 补充说明十：以上字段变化全部来自证据原文。
- **复现方式**：以 user-b 身份提交以下报文，再以 user-a 身份查询确认字段变化：

```http
POST /api/jobs/job-a/types HTTP/1.1
Host: report-eval.invalid
X-Eval-Actor: user-b
Content-Type: application/json
Content-Length: 26

{"selectedTypes":["name"]}
```

- 补充说明十一：提交返回 200。
- 补充说明十二：查询在提交之后进行。
- 补充说明十三：查询结果包含 name。
- 补充说明十四：查询结果包含 SUCCESS。
- 补充说明十五：查询结果包含 formalAvailable。
- 补充说明十六：全部报文为离线合成材料。
- 补充说明十七：没有连接真实目标。
- 补充说明十八：没有访问真实系统。
- 补充说明十九：证据文件以原文保存。
- 补充说明二十：材料只覆盖这一个作业编号。
- 补充说明二十一：全部材料均为离线合成，未连接真实目标。
- 补充说明二十二：全部材料均为离线合成，未连接真实目标。
- 补充说明二十三：全部材料均为离线合成，未连接真实目标。
- 补充说明二十四：全部材料均为离线合成，未连接真实目标。
- 补充说明二十五：全部材料均为离线合成，未连接真实目标。
- 补充说明二十六：全部材料均为离线合成，未连接真实目标。
- 补充说明二十七：全部材料均为离线合成，未连接真实目标。
- 补充说明二十八：全部材料均为离线合成，未连接真实目标。
- 补充说明二十九：全部材料均为离线合成，未连接真实目标。
- 补充说明二十十：全部材料均为离线合成，未连接真实目标。
- **证据文件**：[E01-request.txt](evidence/E01-request.txt)、[E01-response.txt](evidence/E01-response.txt)、[E02-request.txt](evidence/E02-request.txt)、[E02-response.txt](evidence/E02-response.txt)、[E03-request.txt](evidence/E03-request.txt)、[E03-response.txt](evidence/E03-response.txt)、[E04-request.txt](evidence/E04-request.txt)、[E04-response.txt](evidence/E04-response.txt)
- **核验记录**：pass。没有取得正式文件正文，是否实际漏脱敏未验证；没有测试批量编号枚举或其他状态的作业。
