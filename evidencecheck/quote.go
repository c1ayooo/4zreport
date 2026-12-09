// Package evidencecheck judges whether a verbatim quote taken from a model
// report can be located byte-for-byte inside evidence bodies. It answers
// only "can this quote be located"; whether a finding stands is decided by
// the caller.
//
// The matching core is ported from ARTEX-Pro evidence/quotes.go
// (checkEvidenceQuotes) by Autumn-27, licensed AGPL-3.0; its storage and
// traffic-snapshot layers were removed so only the pure comparison remains.
// This repository is distributed with 4zrcin under AGPL-3.0.
package evidencecheck

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	// The ported quote validity window: below 8 runes a verbatim quote can
	// hit almost any text and proves nothing, above 2048 runes it is no
	// longer a quote but a copy.
	minQuoteRunes = 8
	maxQuoteRunes = 2048
	// The ported per-check cap on quote count, kept as a caller contract.
	maxQuoteCount = 16
)

// Body is one comparable piece of evidence text, identified by an ID the
// caller controls. Text is compared in place; it is never copied.
type Body struct {
	ID   string
	Text []byte
}

// Verdict is the closed three-state conclusion for one quote. The zero
// value is VerdictNotChecked, matching the state "no check happened".
type Verdict int8

const (
	// VerdictNotChecked means the quote could not be assessed: no
	// comparable bodies, or the quote itself is not assessable (blank,
	// shorter than 8 runes, longer than 2048 runes).
	VerdictNotChecked Verdict = iota
	// VerdictUnmatched means bodies were comparable and the quote is
	// nowhere in them, byte-for-byte.
	VerdictUnmatched
	// VerdictMatched means the quote was located verbatim inside one body.
	VerdictMatched
)

func (v Verdict) String() string {
	switch v {
	case VerdictMatched:
		return "matched"
	case VerdictUnmatched:
		return "unmatched"
	case VerdictNotChecked:
		return "not_checked"
	default:
		return "invalid"
	}
}

// Result carries the verdict for one quote, plus the location of the hit
// when the verdict is VerdictMatched. BodyID, Start and End are meaningful
// only for VerdictMatched; Start and End are byte offsets into Body.Text
// with End exclusive, so Body.Text[Start:End] is the matched region.
type Result struct {
	Verdict Verdict
	BodyID  string
	Start   int
	End     int
}

// Check locates one verbatim quote inside the bodies. Bodies are scanned in
// order and the first hit wins. The quote is compared raw bytes, exactly as
// the ported source does: no case folding, no whitespace or newline
// normalization, and the offsets are byte offsets.
func Check(quote string, bodies []Body) (Result, error) {
	if err := validateBodies(bodies); err != nil {
		return Result{}, err
	}
	return locate(quote, bodies), nil
}

// CheckQuotes locates each quote in order and returns one result per quote,
// in the same order. A batch is limited to 16 quotes, the ported per-check
// cap; exceeding it is a caller contract violation and returns an error.
func CheckQuotes(quotes []string, bodies []Body) ([]Result, error) {
	if len(quotes) > maxQuoteCount {
		return nil, fmt.Errorf("evidencecheck: quote count %d exceeds limit %d", len(quotes), maxQuoteCount)
	}
	if err := validateBodies(bodies); err != nil {
		return nil, err
	}
	out := make([]Result, len(quotes))
	for i, q := range quotes {
		out[i] = locate(q, bodies)
	}
	return out, nil
}

// locate assumes bodies are already validated.
func locate(quote string, bodies []Body) Result {
	runes := utf8.RuneCountInString(quote)
	if len(bodies) == 0 || strings.TrimSpace(quote) == "" || runes < minQuoteRunes || runes > maxQuoteRunes {
		return Result{Verdict: VerdictNotChecked}
	}
	for _, b := range bodies {
		start := bytes.Index(b.Text, []byte(quote))
		if start >= 0 {
			return Result{Verdict: VerdictMatched, BodyID: b.ID, Start: start, End: start + len(quote)}
		}
	}
	return Result{Verdict: VerdictUnmatched}
}

func validateBodies(bodies []Body) error {
	seen := make(map[string]struct{}, len(bodies))
	for _, b := range bodies {
		if b.ID == "" {
			return errors.New("evidencecheck: body ID is empty")
		}
		if _, ok := seen[b.ID]; ok {
			return fmt.Errorf("evidencecheck: duplicate body ID %q", b.ID)
		}
		seen[b.ID] = struct{}{}
	}
	return nil
}
