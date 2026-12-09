package replay

import (
	"bytes"
	"strings"
	"testing"
)

// TestPrepareReframesCapturedPacketIntoReplayableHTTP11 guards the core
// export behavior: a captured packet with bare-LF line endings, a non-HTTP/1
// version token and a stale Content-Length comes out as a CRLF-framed
// HTTP/1.1 packet with recomputed framing, keeping every captured header
// verbatim (credentials included).
func TestPrepareReframesCapturedPacketIntoReplayableHTTP11(t *testing.T) {
	packet := []byte("POST /submit HTTP/2.0\n" +
		"Host: app.example.test\n" +
		"Authorization: Bearer session-secret\n" +
		"Cookie: sid=cookie-secret\n" +
		"Content-Length: 1\n" +
		"Content-Type: application/octet-stream\n" +
		"\npayload")
	entries := Prepare([]Request{{ID: "req-1", Packet: packet}})
	if len(entries) != 1 {
		t.Fatalf("entries=%d", len(entries))
	}
	entry := entries[0]
	if entry.Skipped {
		t.Fatalf("skipped: %s", entry.Reason)
	}
	text := string(entry.Packet)
	for _, want := range []string{
		"POST /submit HTTP/1.1\r\n",
		"Host: app.example.test\r\n",
		"Authorization: Bearer session-secret\r\n",
		"Cookie: sid=cookie-secret\r\n",
		"Content-Length: 7\r\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("packet is missing %q: %q", want, text)
		}
	}
	if strings.Contains(text, "Transfer-Encoding:") || !bytes.HasSuffix(entry.Packet, []byte("payload")) {
		t.Fatalf("packet was not framed as a replayable HTTP/1.1 packet: %q", text)
	}
	// The head must be uniformly CRLF: every LF is preceded by CR.
	for index, b := range entry.Packet {
		if b == '\n' && (index == 0 || entry.Packet[index-1] != '\r') {
			t.Fatalf("packet contains a bare LF at %d: %q", index, text)
		}
	}
	if entry.Method != "POST" || entry.Target != "/submit" || entry.Host != "app.example.test" {
		t.Fatalf("entry fields are wrong: %+v", entry)
	}
}

// TestPrepareDecodesChunkedBodyAndReframesWithContentLength guards the
// chunked rule: chunked framing is decoded and replaced by Content-Length
// over the decoded bytes, so the replay packet carries one complete body.
func TestPrepareDecodesChunkedBodyAndReframesWithContentLength(t *testing.T) {
	packet := []byte("POST /u HTTP/1.1\r\n" +
		"Host: app.example.test\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"\r\n" +
		"5\r\nhello\r\n2\r\nok\r\n0\r\n\r\n")
	entry := Prepare([]Request{{ID: "chunked", Packet: packet}})[0]
	if entry.Skipped {
		t.Fatalf("skipped: %s", entry.Reason)
	}
	if string(entry.Body) != "hellook" {
		t.Fatalf("decoded body=%q", entry.Body)
	}
	text := string(entry.Packet)
	if !strings.Contains(text, "Content-Length: 7\r\n") || strings.Contains(text, "Transfer-Encoding:") {
		t.Fatalf("chunked packet was not reframed: %q", text)
	}
	if !bytes.HasSuffix(entry.Packet, []byte("hellook")) {
		t.Fatalf("packet body is not the decoded payload: %q", text)
	}
}

// TestPrepareKeepsCapturedBodyBytesVerbatim guards byte fidelity: binary
// body bytes survive unchanged in the entry and in the packet tail.
func TestPrepareKeepsCapturedBodyBytesVerbatim(t *testing.T) {
	body := []byte{0, 0x7f, 'o', 'k', '\r', '\n', 'x'}
	packet := []byte("POST /bin HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
	packet = append(packet, body...)
	entry := Prepare([]Request{{ID: "binary", Packet: packet}})[0]
	if entry.Skipped {
		t.Fatalf("skipped: %s", entry.Reason)
	}
	if !bytes.Equal(entry.Body, body) || !bytes.HasSuffix(entry.Packet, body) {
		t.Fatalf("binary body was altered: body=%v packet=%v", entry.Body, entry.Packet)
	}
	if !entry.ContentLengthSet || !strings.Contains(string(entry.Packet), "Content-Length: 7\r\n") {
		t.Fatalf("body without framing did not get a computed Content-Length: %q", entry.Packet)
	}
}

// TestPrepareSkipsIncompleteRequestsWithoutInventingFields guards the
// completeness rules: a request without a request line, without a Host, or
// with a truncated packet is not generated, and the reason is reported
// verbatim for the caller to display. Nothing is filled in or guessed.
func TestPrepareSkipsIncompleteRequestsWithoutInventingFields(t *testing.T) {
	cases := []struct {
		name   string
		packet []byte
		reason string
	}{
		{"empty packet", nil, "保全报文为空"},
		{"head without terminating blank line is truncated",
			[]byte("GET / HTTP/1.1\r\nHost: app.example.test\r\n"),
			"头部没有结束空行，报文疑似被截断"},
		{"missing request line",
			[]byte("\r\nHost: app.example.test\r\n\r\n"),
			"缺少请求行"},
		{"request line without version token",
			[]byte("GET /x\r\nHost: app.example.test\r\n\r\n"),
			"请求行不完整"},
		{"request line with non-HTTP version token",
			[]byte("GET /x NOTHTTP\r\nHost: app.example.test\r\n\r\n"),
			"请求行不完整"},
		{"header line without colon",
			[]byte("GET /x HTTP/1.1\r\nHost: app.example.test\r\nBrokenHeader\r\n\r\n"),
			"请求头格式无效"},
		{"missing Host is never filled in",
			[]byte("GET /x HTTP/1.1\r\nAuthorization: Bearer x\r\n\r\n"),
			"缺少 Host，无法确定目标主机"},
		{"Host header with empty value does not count",
			[]byte("GET /x HTTP/1.1\r\nHost: \r\n\r\n"),
			"缺少 Host，无法确定目标主机"},
		{"declared Content-Length exceeds captured body",
			[]byte("POST /x HTTP/1.1\r\nHost: app.example.test\r\nContent-Length: 100\r\n\r\nabc"),
			"正文被截断：声明 Content-Length 100 字节，实际 3 字节"},
		{"conflicting Content-Length headers",
			[]byte("POST /x HTTP/1.1\r\nHost: app.example.test\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc"),
			"Content-Length 存在冲突"},
		{"unparsable Content-Length",
			[]byte("POST /x HTTP/1.1\r\nHost: app.example.test\r\nContent-Length: many\r\n\r\nabc"),
			"Content-Length 无法解析"},
		{"unsupported Transfer-Encoding",
			[]byte("POST /x HTTP/1.1\r\nHost: app.example.test\r\nTransfer-Encoding: gzip\r\n\r\nabc"),
			"Transfer-Encoding 不支持重放"},
		{"truncated chunked data",
			[]byte("POST /x HTTP/1.1\r\nHost: app.example.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel"),
			"chunked 正文被截断"},
		{"malformed chunked size line",
			[]byte("POST /x HTTP/1.1\r\nHost: app.example.test\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n0\r\n\r\n"),
			"chunked 正文不完整或格式无效"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entry := Prepare([]Request{{ID: "case", Packet: tc.packet}})[0]
			if !entry.Skipped {
				t.Fatalf("incomplete request was generated: %+v", entry)
			}
			if entry.Packet != nil || entry.Reason != tc.reason {
				t.Fatalf("packet=%v reason=%q want %q", entry.Packet, entry.Reason, tc.reason)
			}
		})
	}
}

// TestPrepareLongBodyIsKeptWithRecomputedFraming guards the reference
// normalization: when the captured body is longer than the declared
// Content-Length, the whole captured body is kept and Content-Length is
// recomputed to the actual byte count.
func TestPrepareLongBodyIsKeptWithRecomputedFraming(t *testing.T) {
	packet := []byte("POST /x HTTP/1.1\r\nHost: app.example.test\r\nContent-Length: 1\r\n\r\nabcdef")
	entry := Prepare([]Request{{ID: "long", Packet: packet}})[0]
	if entry.Skipped {
		t.Fatalf("skipped: %s", entry.Reason)
	}
	if string(entry.Body) != "abcdef" || !strings.Contains(string(entry.Packet), "Content-Length: 6\r\n") {
		t.Fatalf("long body was not kept verbatim: %+v", entry)
	}
}

// TestPrepareValidatesCallerScheme guards the scheme rule: the caller may
// state the protocol it captured (http or https, empty meaning unknown);
// anything else is refused per entry instead of guessed.
func TestPrepareValidatesCallerScheme(t *testing.T) {
	packet := []byte("GET /a HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
	for _, scheme := range []string{"HTTPS", "HTTP", "ftp", "http "} {
		entry := Prepare([]Request{{ID: "case", Scheme: scheme, Packet: packet}})[0]
		if !entry.Skipped || entry.Reason != "Scheme 取值无效：只接受 http 或 https，留空则不猜" {
			t.Fatalf("scheme %q was accepted: %+v", scheme, entry)
		}
	}
	good := Prepare([]Request{
		{ID: "tls", Scheme: "https", Packet: packet},
		{ID: "plain", Scheme: "http", Packet: packet},
		{ID: "unknown", Packet: packet},
	})
	wantSchemes := map[string]string{"tls": "https", "plain": "http", "unknown": ""}
	for _, entry := range good {
		if entry.Skipped {
			t.Fatalf("valid scheme rejected: %+v", entry)
		}
		if entry.Scheme != wantSchemes[entry.ID] {
			t.Fatalf("entry %s scheme=%q want %q", entry.ID, entry.Scheme, wantSchemes[entry.ID])
		}
	}
}

// come back in input order, generated and skipped side by side, and the
// input packets are not modified.
func TestPrepareKeepsOrderAndPreservesInput(t *testing.T) {
	good := []byte("GET /a HTTP/1.1\r\nHost: h1.example.test\r\n\r\n")
	bad := []byte("GET /b HTTP/1.1\r\n\r\n")
	entries := Prepare([]Request{
		{ID: "first", Packet: good},
		{ID: "second", Packet: bad},
		{ID: "third", Packet: good},
	})
	if len(entries) != 3 || entries[0].ID != "first" || entries[1].ID != "second" || entries[2].ID != "third" {
		t.Fatalf("entries out of order: %+v", entries)
	}
	if entries[0].Skipped || !entries[1].Skipped || entries[2].Skipped {
		t.Fatalf("skip flags are wrong: %+v", entries)
	}
	if entries[0].Host != "h1.example.test" || entries[2].Host != "h1.example.test" {
		t.Fatalf("per-entry host is wrong: %+v", entries)
	}
	if string(good) != "GET /a HTTP/1.1\r\nHost: h1.example.test\r\n\r\n" {
		t.Fatalf("input packet was modified: %q", good)
	}
	if Prepare(nil) != nil {
		t.Fatalf("empty input should yield no entries")
	}
}
