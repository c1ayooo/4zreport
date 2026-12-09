# replay 复现材料

从保全的原始 HTTP 请求生成复现材料：一个 Burp 可导入的复现包（zip 字节）与一份复现脚本（POSIX shell，每条请求一条可直接执行的命令）。纯函数：不读写文件系统、不联网、不取当前时间，输出字节交给调用方落盘。

移植来源：ARTEX-Pro 的 `server/burp_package.go` 与 `server/burp_package_test.go`（原作者 Autumn-27，AGPL-3.0）。参考源的 `server/delivery_redact.go` 不移植：操作员决定复现材料按原件输出，不做脱敏。

## 输入

- `Request`：一条保全请求，`ID`（调用方编号，进清单与文件名）、`Scheme`（可选，保全时观察到的协议，只接受 `http` 或 `https`，留空表示未知）与完整原始报文 `Packet`（请求行、头部、正文的字节）。
- `Archive` 另收 `generatedAt`，写进清单，由调用方传入。

## 输出

- `Prepare`：逐条给出 `Entry`——生成（`Method`/`Target`/`Host`/`Scheme`/`Headers`/`Body`/`Packet`/`ContentLengthSet`）或未生成（`Skipped` + `Reason`），顺序与输入一致，原因由调用方原样展示。
- `Archive`：zip 字节。`requests/001-<ID>-request.http` 一条一个文件；`manifest.json` 列出条目（ID、方法、目标、Host、scheme、文件名、正文 SHA-256；scheme 留空原样记空串）与 `skipped` 列表（ID、原因）；`README.txt` 说明用法与授权提醒。没有可复现请求时报错，不产出空壳。
- `Script`：shell 脚本字节，每条生成的请求一条 `curl` 命令；URL 按记录的 `Scheme` 生成，留空按 `http://`；正文经 base64 管道进 `curl --data-binary @-`，保证二进制字节保真；未生成或无法渲染成命令的请求以注释行说明原因。依赖目标机有 `curl` 与 `base64 -d`。没有可复现请求时报错。

## 规则

与参考源一致的整理规则：

- 头部行按原样保留、顺序不变；头部结束空行之后的全部字节算正文，正文按采集字节保留。
- 非 HTTP/1.x 的协议版本改写为 HTTP/1.1。
- 原 Content-Length 与 Transfer-Encoding 头剔除，按实际正文字节数重写 Content-Length（原有帧头且正文为空时写 `Content-Length: 0`）。
- 报文统一 CRLF。
- 值不做脱敏（`delivery_redact.go` 不移植）。

本仓收紧或新增的规则：

- 缺少 Host（或 Host 值为空）不生成该条；参考源会从采集 URL 补 Host，本包没有 URL 输入，也不猜测。
- `Scheme` 只接受 `http`、`https` 或留空（大小写变体也不接受，避免悄悄归一化）；其他取值该条按未生成处理。
- 头部没有结束空行、正文短于声明的 Content-Length、chunked 帧不完整或非法，都视为报文被截断，不生成该条并给出原因；参考源依赖证据库保证正文完整，没有这条检查。
- Transfer-Encoding 只接受恰为 `chunked` 的值，解码后按 Content-Length 重新封帧；其他值不生成该条。
- 多个 Content-Length 互相冲突或无法解析时不生成该条；正文长于声明值时按参考源做法整体保留并按实际长度重写。
- 单条请求的问题只影响该条；参考源里任何一条失败会放弃整个包。

未生成的全部原因（`Entry.Reason` 原文）：保全报文为空；头部没有结束空行，报文疑似被截断；缺少请求行；请求行不完整；请求头格式无效；缺少 Host，无法确定目标主机；Content-Length 无法解析；Content-Length 存在冲突；`正文被截断：声明 Content-Length N 字节，实际 M 字节`；Transfer-Encoding 不支持重放；chunked 正文被截断；chunked 正文不完整或格式无效。

## 已知限制

- 复现脚本里的 URL 按调用方记录的 `Scheme` 生成；留空表示保全时不知道协议，脚本按 `http://` 生成，不猜。请求行目标是绝对形式（自带 http(s)://）时直接使用该目标，`Scheme` 不参与拼址。
- 脚本依赖 `curl` 与 GNU/BusyBox 风格的 `base64 -d`；正文为空且带帧头时显式补 `-H 'Content-Length: 0'`。
- 请求行目标既不是路径形式也不是绝对形式（如 `OPTIONS *`）时，复现包内的 .http 文件照常生成，脚本只给注释。
- 输入只有请求，没有响应证据，复现包不含 responses/；包内没有发送或执行任何请求。
- ID 进文件名时只保留 `[A-Za-z0-9._-]`，其余字符替换为 `_`；序号前缀保证文件名唯一。
