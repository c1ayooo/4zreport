package replay

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Script renders entries into a POSIX shell reproduction script: one
// directly executable curl command per generated request, with the body fed
// through a base64 pipe so captured bytes — including binary ones — replay
// exactly. Skipped requests and requests whose target cannot become a URL
// appear as comment lines stating why, so the script stays self-describing.
// The URL scheme comes from the caller's recorded scheme and defaults to
// http when the caller left it empty. The script requires curl and
// base64 -d on the host.
func Script(entries []Entry) ([]byte, error) {
	generated := 0
	var out strings.Builder
	out.WriteString("#!/bin/sh\n")
	out.WriteString("# 4zreport 复现脚本：由保全的原始请求生成，认证信息按原件保留，不做脱敏。\n")
	out.WriteString("# 运行前确认目标在授权测试范围内。依赖 curl 与 base64 命令；\n")
	out.WriteString("# URL 按保全时记录的协议生成，未记录的按 http:// 生成。\n")
	for _, entry := range entries {
		if entry.Skipped || entry.Packet == nil {
			fmt.Fprintf(&out, "\n# %s：未生成（%s）\n", entry.ID, entry.Reason)
			continue
		}
		generated++
		command, reason := commandFor(entry)
		if reason != "" {
			fmt.Fprintf(&out, "\n# %d. %s：%s；请改用包内的 .http 文件\n", generated, entry.ID, reason)
			continue
		}
		fmt.Fprintf(&out, "\n# %d. %s\n%s\n", generated, entry.ID, command)
	}
	if generated == 0 {
		return nil, errors.New("没有可复现的请求")
	}
	return []byte(out.String()), nil
}

// commandFor turns one generated entry into a single shell line. A non-empty
// reason means the packet is fine but no faithful command exists.
func commandFor(entry Entry) (string, string) {
	target := entry.Target
	var url string
	switch {
	case strings.HasPrefix(strings.ToLower(target), "http://"),
		strings.HasPrefix(strings.ToLower(target), "https://"):
		// Absolute-form target: the packet itself names the scheme and host.
		url = target
	case strings.HasPrefix(target, "/"):
		// Origin-form: the URL scheme comes from the caller's recorded
		// scheme, defaulting to http when unknown; Host is the authority.
		scheme := entry.Scheme
		if scheme == "" {
			scheme = "http"
		}
		url = scheme + "://" + entry.Host + target
	default:
		return "", "请求行目标不是路径或绝对形式"
	}
	if strings.ContainsAny(url, "\r\x00") {
		return "", "请求头含无法放入 shell 命令的控制字符"
	}
	for _, line := range entry.Headers {
		if strings.ContainsAny(line, "\r\x00") {
			return "", "请求头含无法放入 shell 命令的控制字符"
		}
	}
	parts := []string{"curl", "-sS", "-i", "-X", shellQuote(entry.Method), shellQuote(url)}
	for _, line := range entry.Headers {
		parts = append(parts, "-H", shellQuote(line))
	}
	if len(entry.Body) == 0 {
		// curl derives no Content-Length for an empty body; reproduce the
		// packet's explicit framing header so servers see the same request.
		if entry.ContentLengthSet {
			parts = append(parts, "-H", shellQuote("Content-Length: 0"))
		}
		return strings.Join(parts, " "), ""
	}
	encoded := base64.StdEncoding.EncodeToString(entry.Body)
	return "printf %s " + shellQuote(encoded) + " | base64 -d | " +
		strings.Join(parts, " ") + " --data-binary @-", ""
}

// shellQuote wraps a value in single quotes, escaping embedded single quotes
// with the standard '\” idiom. Base64 payloads contain no quotes; header
// values and URLs might.
func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}
