package replay

import (
	"encoding/base64"
	"strings"
	"testing"
)

// TestScriptEmitsOneExecutableCommandPerRequest guards the script contract:
// every generated request becomes exactly one directly executable curl
// command; bodies travel through a base64 pipe so binary bytes survive;
// skipped requests appear as explanatory comments, not commands.
func TestScriptEmitsOneExecutableCommandPerRequest(t *testing.T) {
	entries := Prepare([]Request{
		{ID: "get-root", Packet: []byte("GET /?a=b HTTP/1.1\r\nHost: app.example.test\r\nAuthorization: Bearer t\r\n\r\n")},
		{ID: "post-empty", Packet: []byte("POST /empty HTTP/1.1\r\nHost: app.example.test\r\nContent-Length: 0\r\n\r\n")},
		{ID: "post-json", Packet: []byte("POST /submit HTTP/1.1\r\nHost: app.example.test\r\nContent-Type: application/json\r\n\r\n{\"a\":1}")},
		{ID: "broken", Packet: []byte("GET /x HTTP/1.1\r\n\r\n")},
	})
	script, err := Script(entries)
	if err != nil {
		t.Fatal(err)
	}
	text := string(script)
	if !strings.HasPrefix(text, "#!/bin/sh\n") {
		t.Fatalf("script has no shell shebang: %q", text)
	}
	get := "curl -sS -i -X 'GET' 'http://app.example.test/?a=b' -H 'Host: app.example.test' -H 'Authorization: Bearer t'"
	empty := "curl -sS -i -X 'POST' 'http://app.example.test/empty' -H 'Host: app.example.test' -H 'Content-Length: 0'"
	body := "printf %s 'eyJhIjoxfQ==' | base64 -d | curl -sS -i -X 'POST' 'http://app.example.test/submit' " +
		"-H 'Host: app.example.test' -H 'Content-Type: application/json' --data-binary @-"
	for _, want := range []string{get, empty, body} {
		if !strings.Contains(text, want) {
			t.Fatalf("script is missing command %q:\n%s", want, text)
		}
	}
	if got := strings.Count(text, "curl -sS"); got != 3 {
		t.Fatalf("script has %d curl commands, want one per generated request:\n%s", got, text)
	}
	decoded, err := base64.StdEncoding.DecodeString("eyJhIjoxfQ==")
	if err != nil || string(decoded) != `{"a":1}` {
		t.Fatalf("base64 payload does not decode to the captured body: %q %v", decoded, err)
	}
	if !strings.Contains(text, "broken：未生成（缺少 Host，无法确定目标主机）") {
		t.Fatalf("skipped request is not explained in the script:\n%s", text)
	}
}

// TestScriptQuotesShellMetacharactersAndSkipsUnrenderableTargets guards the
// rendering rules: single quotes in header values are escaped for the shell,
// an absolute-form request-line target is used verbatim as the URL, and a
// target that is neither path-form nor absolute yields a comment instead of
// a command (the .http packet is still generated).
func TestScriptQuotesShellMetacharactersAndSkipsUnrenderableTargets(t *testing.T) {
	entries := Prepare([]Request{
		{ID: "quoted", Packet: []byte("GET /q HTTP/1.1\r\nHost: app.example.test\r\nX-Note: it's fine\r\n\r\n")},
		{ID: "absolute", Packet: []byte("GET http://gate.example.test/x HTTP/1.1\r\nHost: inner.example.test\r\n\r\n")},
		{ID: "asterisk", Packet: []byte("OPTIONS * HTTP/1.1\r\nHost: app.example.test\r\n\r\n")},
	})
	script, err := Script(entries)
	if err != nil {
		t.Fatal(err)
	}
	text := string(script)
	if !strings.Contains(text, `-H 'X-Note: it'\''s fine'`) {
		t.Fatalf("single quotes were not shell-escaped:\n%s", text)
	}
	if !strings.Contains(text, "curl -sS -i -X 'GET' 'http://gate.example.test/x' -H 'Host: inner.example.test'") {
		t.Fatalf("absolute-form target was not used verbatim:\n%s", text)
	}
	if !strings.Contains(text, "asterisk：请求行目标不是路径或绝对形式") {
		t.Fatalf("unrenderable target is not explained:\n%s", text)
	}
	if strings.Count(text, "curl -sS") != 2 {
		t.Fatalf("unrenderable target produced a command:\n%s", text)
	}
	for _, entry := range entries {
		if entry.ID == "asterisk" && entry.Skipped {
			t.Fatalf("asterisk packet should still be generated: %+v", entry)
		}
	}
}

// TestScriptUsesCallerSchemeForURLs guards the scheme rule: the script
// builds URLs from the caller-supplied scheme; an empty scheme keeps the
// historical http default so behavior is unchanged for callers that do not
// pass one.
func TestScriptUsesCallerSchemeForURLs(t *testing.T) {
	packet := []byte("GET /a HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
	script, err := Script(Prepare([]Request{
		{ID: "tls", Scheme: "https", Packet: packet},
		{ID: "plain", Packet: packet},
	}))
	if err != nil {
		t.Fatal(err)
	}
	text := string(script)
	if !strings.Contains(text, "curl -sS -i -X 'GET' 'https://app.example.test/a'") {
		t.Fatalf("caller scheme https did not reach the URL:\n%s", text)
	}
	if !strings.Contains(text, "curl -sS -i -X 'GET' 'http://app.example.test/a'") {
		t.Fatalf("empty scheme did not keep the http default:\n%s", text)
	}
	if strings.Count(text, "curl -sS") != 2 {
		t.Fatalf("unexpected command count:\n%s", text)
	}
}

// TestScriptRejectsWhenNothingGenerated guards the stop line: a script with
// only comments is not produced; the caller learns there is nothing to run.
func TestScriptRejectsWhenNothingGenerated(t *testing.T) {
	entries := Prepare([]Request{{ID: "broken", Packet: []byte("GET /x HTTP/1.1\r\n\r\n")}})
	if _, err := Script(entries); err == nil {
		t.Fatal("script was built from zero generated requests")
	}
	if _, err := Script(nil); err == nil {
		t.Fatal("script was built from an empty entry list")
	}
}
