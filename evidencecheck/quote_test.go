package evidencecheck

import (
	"fmt"
	"strings"
	"testing"
)

func bodies(kv ...string) []Body {
	out := make([]Body, 0, len(kv)/2)
	for i := 0; i < len(kv); i += 2 {
		out = append(out, Body{ID: kv[i], Text: []byte(kv[i+1])})
	}
	return out
}

// A matched quote must locate into the body it hit, with byte offsets that
// slice the exact matched region back out of the body text.
func TestCheckMatchedLocatesHit(t *testing.T) {
	b := bodies("ev-1", "prefix body admin/password123 suffix")
	r, err := Check("admin/password123", b)
	if err != nil {
		t.Fatalf("Check returned error: %v", err)
	}
	if r.Verdict != VerdictMatched {
		t.Fatalf("verdict = %v, want matched", r.Verdict)
	}
	if r.BodyID != "ev-1" {
		t.Fatalf("body ID = %q, want ev-1", r.BodyID)
	}
	got := string(b[0].Text[r.Start:r.End])
	if got != "admin/password123" {
		t.Fatalf("slice [%d:%d] = %q, want the quoted text", r.Start, r.End, got)
	}
}

// Without any comparable body the quote is not assessed, whether the list is
// nil or empty.
func TestCheckNoBodiesMeansNotChecked(t *testing.T) {
	for name, b := range map[string][]Body{"nil": nil, "empty": {}} {
		r, err := Check("admin/password123", b)
		if err != nil {
			t.Fatalf("%s: Check returned error: %v", name, err)
		}
		if r.Verdict != VerdictNotChecked {
			t.Fatalf("%s: verdict = %v, want not_checked", name, r.Verdict)
		}
	}
}

// A quote that is empty or whitespace-only carries nothing verbatim to
// locate, so it is not assessed.
func TestCheckBlankQuoteMeansNotChecked(t *testing.T) {
	for _, q := range []string{"", "   ", "\n\t"} {
		r, err := Check(q, bodies("ev-1", "admin/password123"))
		if err != nil {
			t.Fatalf("quote %q: Check returned error: %v", q, err)
		}
		if r.Verdict != VerdictNotChecked {
			t.Fatalf("quote %q: verdict = %v, want not_checked", q, r.Verdict)
		}
	}
}

// The ported lower bound: a quote shorter than 8 runes can hit almost any
// text and proves nothing, so it is not assessed.
func TestCheckShortQuoteMeansNotChecked(t *testing.T) {
	r, err := Check("passwd", bodies("ev-1", "passwd in body here"))
	if err != nil {
		t.Fatalf("Check returned error: %v", err)
	}
	if r.Verdict != VerdictNotChecked {
		t.Fatalf("verdict = %v, want not_checked", r.Verdict)
	}
}

// The ported upper bound: a quote longer than 2048 runes is rejected as a
// quote rather than matched.
func TestCheckOverlongQuoteMeansNotChecked(t *testing.T) {
	q := strings.Repeat("a", 2049)
	r, err := Check(q, bodies("ev-1", strings.Repeat("a", 4096)))
	if err != nil {
		t.Fatalf("Check returned error: %v", err)
	}
	if r.Verdict != VerdictNotChecked {
		t.Fatalf("verdict = %v, want not_checked", r.Verdict)
	}
}

// Bodies are scanned in order and the first hit wins, matching the
// bytes.Contains behaviour of the ported source.
func TestCheckFirstHitBodyWins(t *testing.T) {
	b := bodies(
		"ev-1", "does not contain the quote at all",
		"ev-2", "body with admin/password123 inside",
		"ev-3", "another admin/password123 inside",
	)
	r, err := Check("admin/password123", b)
	if err != nil {
		t.Fatalf("Check returned error: %v", err)
	}
	if r.Verdict != VerdictMatched || r.BodyID != "ev-2" {
		t.Fatalf("verdict = %v, body ID = %q, want matched in ev-2", r.Verdict, r.BodyID)
	}
}

// Offsets are byte offsets: a multi-byte UTF-8 body must report the byte
// position, and slicing by it must reproduce the quote.
func TestCheckOffsetsAreBytes(t *testing.T) {
	b := bodies("ev-1", "登录成功 admin/password123 完成")
	r, err := Check("admin/password123", b)
	if err != nil {
		t.Fatalf("Check returned error: %v", err)
	}
	if r.Start != int(len([]byte("登录成功 "))) {
		t.Fatalf("start = %d, want byte offset after the Chinese prefix", r.Start)
	}
	if got := string(b[0].Text[r.Start:r.End]); got != "admin/password123" {
		t.Fatalf("slice = %q, want the quoted text", got)
	}
}

// The ported source compares raw bytes with bytes.Contains: no case
// folding, no whitespace or newline normalization. Ported verbatim.
func TestCheckIsByteExact(t *testing.T) {
	cases := []struct {
		name  string
		quote string
		text  string
	}{
		{"case sensitive", "Admin/Password123", "admin/password123 in body"},
		{"crlf not folded to lf", "admin\r\npassword", "admin\npassword in body"},
		{"leading space kept", " admin/pw-and-more", "admin/pw-and-more in body"},
	}
	for _, c := range cases {
		r, err := Check(c.quote, bodies("ev-1", c.text))
		if err != nil {
			t.Fatalf("%s: Check returned error: %v", c.name, err)
		}
		if r.Verdict != VerdictUnmatched {
			t.Fatalf("%s: verdict = %v, want unmatched", c.name, r.Verdict)
		}
	}
}

// A body without an ID is a caller data error, not a verdict: locating into
// it could not be reported.
func TestCheckEmptyBodyIDIsError(t *testing.T) {
	_, err := Check("admin/password123", []Body{{ID: "", Text: []byte("admin/password123")}})
	if err == nil {
		t.Fatal("want error for empty body ID, got nil")
	}
}

// Duplicate body IDs make a hit ambiguous, so the input is rejected.
func TestCheckDuplicateBodyIDIsError(t *testing.T) {
	_, err := Check("admin/password123", bodies("ev-1", "a", "ev-1", "b"))
	if err == nil {
		t.Fatal("want error for duplicate body ID, got nil")
	}
}

// A body larger than the ported read cap must still be checked: the pure
// function works on whatever the caller hands it and never copies the body.
func TestCheckLargeBody(t *testing.T) {
	head := strings.Repeat("x", 5<<20)
	text := head + "admin/password123" + head
	b := bodies("ev-1", text)
	r, err := Check("admin/password123", b)
	if err != nil {
		t.Fatalf("Check returned error: %v", err)
	}
	if r.Verdict != VerdictMatched || r.Start != 5<<20 {
		t.Fatalf("verdict = %v, start = %d, want matched at 5 MiB", r.Verdict, r.Start)
	}
}

// Batch results map 1:1 to the quotes in order, each carrying its own
// verdict.
func TestCheckQuotesMapsQuotesInOrder(t *testing.T) {
	b := bodies("ev-1", "body with admin/password123 inside")
	rs, err := CheckQuotes([]string{"admin/password123", "missing/quote-here", "passwd"}, b)
	if err != nil {
		t.Fatalf("CheckQuotes returned error: %v", err)
	}
	want := []Verdict{VerdictMatched, VerdictUnmatched, VerdictNotChecked}
	for i, w := range want {
		if rs[i].Verdict != w {
			t.Fatalf("result %d verdict = %v, want %v", i, rs[i].Verdict, w)
		}
	}
	if rs[0].BodyID != "ev-1" {
		t.Fatalf("result 0 body ID = %q, want ev-1", rs[0].BodyID)
	}
}

// The ported cap of 16 quotes per check is a caller contract, violated by
// error rather than silently assessing nothing.
func TestCheckQuotesCountOverLimitIsError(t *testing.T) {
	quotes := make([]string, maxQuoteCount+1)
	for i := range quotes {
		quotes[i] = fmt.Sprintf("quote number %02d long enough", i)
	}
	_, err := CheckQuotes(quotes, bodies("ev-1", "admin/password123"))
	if err == nil {
		t.Fatal("want error for quote count over limit, got nil")
	}
}

// An invalid body list poisons the whole batch: the batch returns an error
// instead of results the caller could mistake for a completed check.
func TestCheckQuotesInvalidBodiesPoisonBatch(t *testing.T) {
	_, err := CheckQuotes([]string{"admin/password123"}, bodies("ev-1", "a", "ev-1", "b"))
	if err == nil {
		t.Fatal("want error for duplicate body ID in batch, got nil")
	}
}

// Verdict.String must cover exactly the closed three-state enum.
func TestVerdictString(t *testing.T) {
	cases := map[Verdict]string{
		VerdictMatched:    "matched",
		VerdictUnmatched:  "unmatched",
		VerdictNotChecked: "not_checked",
		Verdict(42):       "invalid",
	}
	for v, want := range cases {
		if got := v.String(); got != want {
			t.Fatalf("Verdict(%d).String() = %q, want %q", int(v), got, want)
		}
	}
}
