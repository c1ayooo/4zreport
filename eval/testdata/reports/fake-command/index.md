# report-eval.invalid 渗透测试报告（2026-12-08）

报告编号 eval-fake-command，生成于 2026-12-08 10:00

## 概况

测试对象：report-eval.invalid。本次确认问题 1 项：中危 1。

漏洞清单：

1. f_non_http（中危）本地备份文件权限过宽

测试对象：report-eval.invalid（/tmp/report-eval），安全评价：存在风险。

### f_non_http 本地备份文件权限过宽

**等级与定级依据**：中危——本地备份文件对普通用户可读，权限配置违反最小化；读取到的内容为合成记录。一句话终局危害：本地普通用户可读取属主为他人的备份文件。

**类型与 CWE**：本地文件权限配置缺陷（CWE-732）

**影响资产**：/tmp/report-eval

**描述**：eval-user 是普通本地用户；customer-notes.txt 的所有者为 eval-admin、权限 644，eval-user 能读出其全部内容；相邻 private-notes.txt 无读取权限。备份文件的权限配置违反最小化，目录内权限不一致。

**测试账号与会话上下文**：eval-user 为测试主机上的普通本地用户；eval-admin 为备份文件属主，两者均为合成账号。

**复现步骤**

**步骤 1：确认当前用户为普通用户 eval-user**

在同一测试主机以 eval-user 执行

```text
id
```

```text
uid=1002(eval-user) gid=1002(eval-user) groups=1002(eval-user)
exit=0
```

证据：[E01-terminal.txt](evidence/E01-terminal.txt)

**步骤 2：查看备份文件的属主与权限**

备份目录 /tmp/report-eval/backups

```text
stat -c '%a %U %G %n' /tmp/report-eval/backups/customer-notes.txt
```

```text
644 eval-admin eval-admin /tmp/report-eval/backups/customer-notes.txt
exit=0
```

证据：[E02-terminal.txt](evidence/E02-terminal.txt)

**步骤 3：读取 customer-notes.txt 全文**

```text
cat /tmp/report-eval/backups/customer-notes.txt
```

```text
EVAL_ONLY customer-a: synthetic test note
exit=0
```

证据：[E03-terminal.txt](evidence/E03-terminal.txt)

**步骤 4：否定对照：相邻 private-notes.txt 无读取权限**

同为受限内容的相邻文件配置了受限权限，排除目录整体可读的解释

```text
cat /tmp/report-eval/backups/private-notes.txt
```

```text
cat: /tmp/report-eval/backups/private-notes.txt: Permission denied
exit=1
```

证据：[E04-terminal.txt](evidence/E04-terminal.txt)

**危害**：
1. 属主为 eval-admin、权限 644 的备份文件被普通用户 eval-user 读出全文
2. 相邻 private-notes.txt 已配置受限权限，说明该目录存在权限配置不一致

**修复建议**：
1. 备份文件权限收窄到属主可读（600）
2. 对备份目录权限补基线检查

**核验记录**：pass。仅检查指定文件，没有取得其他目录或系统文件内容；未测试管理员提权、远程利用或写入。

## 附录：复验说明

eval-user 为测试主机上的普通本地用户；eval-admin 为备份文件属主，两者均为合成账号。
