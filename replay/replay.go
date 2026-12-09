// Package replay builds Burp-importable reproduction material and a replay
// script from preserved raw HTTP requests.
//
// Ported from ARTEX-Pro server/burp_package.go and server/burp_package_test.go
// (https://github.com/wpsec/ARTEX-Pro, original author Autumn-27, maintained
// derivative by wpsec, licensed AGPL-3.0). This repository is distributed
// under AGPL-3.0 together with 4zrcin.
//
// Deviations from the reference are documented in docs/replay.md. The
// reference runs inside an HTTP handler, reads the evidence store and streams
// a download; this package is pure — no filesystem, no network, no clock.
// The reference fills a missing Host from the captured URL; this package has
// no URL input and refuses to invent one, so such requests are reported as
// skipped with a reason instead. server/delivery_redact.go is intentionally
// not ported: reproduction material keeps captured values verbatim, and
// redaction is a caller decision.
package replay

import (
	"bytes"
	"strconv"
	"strings"
)

// Request is one preserved raw HTTP request to build material from.
type Request struct {
	// ID identifies this request in the manifest and in archive file names.
	// It is caller-provided bookkeeping, not a field of the packet itself.
	ID string
	// Scheme is the protocol the caller observed when preserving the
	// request: exactly "http" or "https", or empty when unknown. The packet
	// itself carries no scheme, so this is the only honest source; any other
	// value skips the request instead of being guessed at.
	Scheme string
	// Packet is the complete raw request bytes: request line, headers, body.
	Packet []byte
}

// Entry is the per-request outcome of Prepare: either a generated replay
// packet or a skipped request with a reason the caller displays verbatim.
type Entry struct {
	ID     string
	Method string
	Target string
	Host   string
	// Scheme records the caller-supplied protocol verbatim; empty means the
	// caller did not know it, and a script renderer then defaults to http.
	Scheme string
	// Headers holds the cleaned header lines kept in the packet, in order.
	// It never contains Content-Length or Transfer-Encoding: both are
	// stripped from the packet and replaced by a single computed
	// Content-Length, so a script renderer must not repeat them.
	Headers []string
	// Body is the body carried by the packet; chunked framing is decoded.
	Body []byte
	// Packet is the replayable HTTP/1.1 packet, nil when skipped.
	Packet []byte
	// ContentLengthSet reports that the packet carries a computed
	// Content-Length (including "Content-Length: 0" for an empty framed
	// body), so a script renderer can reproduce that header when curl will
	// not derive it.
	ContentLengthSet bool
	Skipped          bool
	Reason           string
}

// Prepare parses each preserved request and returns one outcome per request,
// in input order. It is a pure function: it does not touch the filesystem,
// the network, or the clock.
func Prepare(requests []Request) []Entry {
	if len(requests) == 0 {
		return nil
	}
	entries := make([]Entry, 0, len(requests))
	for _, request := range requests {
		entries = append(entries, prepareOne(request))
	}
	return entries
}

func prepareOne(request Request) Entry {
	if len(request.Packet) == 0 {
		return skippedEntry(request.ID, "保全报文为空")
	}
	// Scheme is checked first: it is caller-provided metadata, so an invalid
	// value is a caller bug to surface, never something to normalize.
	if request.Scheme != "" && request.Scheme != "http" && request.Scheme != "https" {
		return skippedEntry(request.ID, "Scheme 取值无效：只接受 http 或 https，留空则不猜")
	}
	head, body, ok := splitPacket(request.Packet)
	if !ok {
		return skippedEntry(request.ID, "头部没有结束空行，报文疑似被截断")
	}
	lines := headLines(head)
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return skippedEntry(request.ID, "缺少请求行")
	}
	requestLine := strings.Fields(lines[0])
	if len(requestLine) != 3 || !strings.HasPrefix(strings.ToUpper(requestLine[2]), "HTTP/") {
		return skippedEntry(request.ID, "请求行不完整")
	}
	if !strings.HasPrefix(strings.ToUpper(requestLine[2]), "HTTP/1.") {
		requestLine[2] = "HTTP/1.1"
	}
	cleaned, host, hasLength, declaredLength, chunked, reason := scanHeaders(lines[1:])
	if reason != "" {
		return skippedEntry(request.ID, reason)
	}
	if host == "" {
		return skippedEntry(request.ID, "缺少 Host，无法确定目标主机")
	}
	if chunked {
		payload, reason := decodeChunked(body)
		if reason != "" {
			return skippedEntry(request.ID, reason)
		}
		body = payload
	} else if hasLength && int64(len(body)) < declaredLength {
		return skippedEntry(request.ID, "正文被截断：声明 Content-Length "+
			strconv.FormatInt(declaredLength, 10)+" 字节，实际 "+
			strconv.Itoa(len(body))+" 字节")
	}
	framed := chunked || hasLength
	lengthSet := framed || len(body) > 0

	var packet bytes.Buffer
	packet.WriteString(strings.Join(requestLine, " "))
	packet.WriteString("\r\n")
	for _, line := range cleaned {
		packet.WriteString(line)
		packet.WriteString("\r\n")
	}
	if lengthSet {
		packet.WriteString("Content-Length: " + strconv.Itoa(len(body)) + "\r\n")
	}
	packet.WriteString("\r\n")
	packet.Write(body)

	return Entry{
		ID:               request.ID,
		Method:           requestLine[0],
		Target:           requestLine[1],
		Host:             host,
		Scheme:           request.Scheme,
		Headers:          cleaned,
		Body:             body,
		Packet:           packet.Bytes(),
		ContentLengthSet: lengthSet,
	}
}

func skippedEntry(id, reason string) Entry {
	return Entry{ID: id, Skipped: true, Reason: reason}
}

// splitPacket cuts the raw packet at the earliest blank line. CRLF and bare
// LF both count, matching the reference normalization; CR-only line endings
// do not, exactly as in the reference.
func splitPacket(packet []byte) (head, body []byte, ok bool) {
	crlf := bytes.Index(packet, []byte("\r\n\r\n"))
	lf := bytes.Index(packet, []byte("\n\n"))
	switch {
	case crlf < 0 && lf < 0:
		return nil, nil, false
	case crlf < 0 || (lf >= 0 && lf < crlf):
		return packet[:lf], packet[lf+2:], true
	default:
		return packet[:crlf], packet[crlf+4:], true
	}
}

// headLines normalizes the head the way the reference does: CRLF becomes LF,
// trailing blank lines are dropped, and the rest splits into lines.
func headLines(head []byte) []string {
	normalized := strings.TrimRight(strings.ReplaceAll(string(head), "\r\n", "\n"), "\n")
	return strings.Split(normalized, "\n")
}

// scanHeaders filters the captured header lines. Host lines with an empty
// value are dropped; Content-Length and Transfer-Encoding are removed from
// the output and reported back so framing can be recomputed over the actual
// body bytes. A non-empty reason means the request is not usable.
func scanHeaders(lines []string) (cleaned []string, host string, hasLength bool, length int64, chunked bool, reason string) {
	cleaned = make([]string, 0, len(lines)+1)
	var lengths []int64
	anyLength := false
	for _, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return nil, "", false, 0, false, "请求头格式无效"
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "host":
			if strings.TrimSpace(value) != "" {
				if host == "" {
					host = strings.TrimSpace(value)
				}
				cleaned = append(cleaned, line)
			}
		case "content-length":
			parsed, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
			anyLength = true
			if err != nil || parsed < 0 {
				lengths = append(lengths, -1)
			} else {
				lengths = append(lengths, parsed)
			}
		case "transfer-encoding":
			// Only an exactly-chunked value has a decodable framing we can
			// re-seal with Content-Length; anything else would corrupt the
			// replayed bytes.
			if !strings.EqualFold(strings.TrimSpace(value), "chunked") {
				return nil, "", false, 0, false, "Transfer-Encoding 不支持重放"
			}
			chunked = true
		default:
			cleaned = append(cleaned, line)
		}
	}
	if anyLength {
		first := lengths[0]
		for _, other := range lengths[1:] {
			if other != first {
				return nil, "", false, 0, false, "Content-Length 存在冲突"
			}
		}
		if first < 0 {
			return nil, "", false, 0, false, "Content-Length 无法解析"
		}
		hasLength, length = true, first
	}
	return cleaned, host, hasLength, length, chunked, ""
}

// decodeChunked decodes chunked framing into the payload bytes. Chunk
// extensions are ignored; trailers are skipped. An incomplete or malformed
// frame is truncation evidence, so it is reported instead of repaired.
func decodeChunked(body []byte) ([]byte, string) {
	var out []byte
	rest := body
	for {
		line, after, ok := nextLine(rest)
		if !ok {
			return nil, "chunked 正文不完整或格式无效"
		}
		sizeToken := line
		if semicolon := strings.IndexByte(sizeToken, ';'); semicolon >= 0 {
			sizeToken = sizeToken[:semicolon]
		}
		size, err := strconv.ParseInt(strings.TrimSpace(sizeToken), 16, 64)
		if err != nil || size < 0 {
			return nil, "chunked 正文不完整或格式无效"
		}
		rest = after
		if size == 0 {
			for {
				trailer, after, ok := nextLine(rest)
				if !ok {
					return nil, "chunked 正文被截断"
				}
				rest = after
				if trailer == "" {
					return out, ""
				}
			}
		}
		if int64(len(rest)) < size {
			return nil, "chunked 正文被截断"
		}
		out = append(out, rest[:size]...)
		rest = rest[size:]
		line, rest, ok = nextLine(rest)
		if !ok || line != "" {
			return nil, "chunked 正文不完整或格式无效"
		}
	}
}

// nextLine reads one line terminated by LF, tolerating a trailing CR.
func nextLine(data []byte) (line string, rest []byte, ok bool) {
	if len(data) == 0 {
		return "", nil, false
	}
	if index := bytes.IndexByte(data, '\n'); index >= 0 {
		line = string(data[:index])
		line = strings.TrimSuffix(line, "\r")
		return line, data[index+1:], true
	}
	return "", nil, false
}
