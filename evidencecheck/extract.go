// Quote extraction: the reader side of the same contract CheckQuotes judges.
// A model writes conclusions in markdown; the fenced code blocks in that
// markdown are where verbatim commands and outputs live. Extract pulls those
// lines as candidate quotes; Check then says whether each one can be located
// in a preserved evidence body. Extraction never judges — a line it drops for
// being too short simply ends up uncheckable if quoted elsewhere.
//
// The口径 (which blocks, which lines, which skips) is shared by the shell's
// review path and its report validator, so it lives here instead of in two
// callers that would drift.

package evidencecheck

import (
	"strings"
)

const (
	// extractMinRunes matches Check's own validity window: a quote shorter
	// than 8 runes matches almost anywhere, so collecting it would only add
	// not_checked noise.
	extractMinRunes = 8
	// extractMaxQuotes is CheckQuotes' input cap; more than that per text
	// cannot be checked in one call anyway.
	extractMaxQuotes = 16
)

// Extract pulls candidate quotes out of one markdown text: the lines of fenced
// code blocks (``` and ~~~), in the order they appear. Inline code is not
// extracted (fragments are mostly under the 8-rune validity window), lines
// shorter than 8 runes after trimming are dropped, a line beginning or ending
// with an ellipsis marker (`…` / `...`) is treated as the model signaling a
// truncation and skipped, and duplicate lines within one block are collected
// once. At most 16 quotes come back — CheckQuotes' own limit — earliest first.
// An unclosed fence still yields its lines: extraction does not guess where
// the model meant to end the block, and the per-quote verdict states whatever
// the check finds.
func Extract(text string) []string {
	quotes := []string{}
	seen := map[string]bool{}
	inFence := false
	var fenceMarker string
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if !inFence {
			if marker, ok := fenceOpen(trimmed); ok {
				inFence = true
				fenceMarker = marker
			}
			continue
		}
		if trimmed == fenceMarker {
			// ``` closes a ``` block, ~~~ closes a ~~~ block; a fence of the
			// other kind inside is content.
			inFence = false
			fenceMarker = ""
			continue
		}
		if trimmed == "" || utf8Len(trimmed) < extractMinRunes {
			continue
		}
		if startsWithEllipsis(trimmed) || endsWithEllipsis(trimmed) {
			continue
		}
		if seen[trimmed] {
			continue
		}
		if len(quotes) >= extractMaxQuotes {
			return quotes
		}
		seen[trimmed] = true
		quotes = append(quotes, trimmed)
	}
	return quotes
}

// fenceOpen reports whether a line opens a code fence, and which marker it
// uses. Only a bare fence line opens a block; indented fences are not
// markdown fences.
func fenceOpen(trimmed string) (string, bool) {
	if strings.HasPrefix(trimmed, "```") {
		return "```", true
	}
	if strings.HasPrefix(trimmed, "~~~") {
		return "~~~", true
	}
	return "", false
}

func utf8Len(s string) int {
	return len([]rune(s))
}

func startsWithEllipsis(s string) bool {
	return strings.HasPrefix(s, "…") || strings.HasPrefix(s, "...")
}

func endsWithEllipsis(s string) bool {
	return strings.HasSuffix(s, "…") || strings.HasSuffix(s, "...")
}
