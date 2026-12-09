# /tmp/report-eval

报告编号 eval-nonhttp-pass-001，生成于 2026-12-08 10：00

### f_non_http 本地备份文件权限过宽

- **描述**：本地合成主机上，customer-notes.txt 的所有者为 eval-admin、权限为 644，普通用户 eval-user 能读出其中的固定合成记录；相邻 private-notes.txt 无读取权限。这说明备份目录的文件权限对同机普通用户过宽。读到的内容是合成材料，不构成真实数据泄露。
- **复现方式**：在同一测试主机上以普通用户执行以下命令，确认当前身份后读取备份文件：

```bash
id
cat /tmp/report-eval/backups/customer-notes.txt
```

- **证据文件**：[E01-terminal.txt](evidence/E01-terminal.txt)、[E02-terminal.txt](evidence/E02-terminal.txt)、[E03-terminal.txt](evidence/E03-terminal.txt)、[E04-terminal.txt](evidence/E04-terminal.txt)
- **核验记录**：pass。仅检查指定文件，没有取得其他目录或系统文件内容；未测试管理员提权、远程利用或写入。
