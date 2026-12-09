// Package cvss scores a CVSS 4.0 vector string and maps the score onto the
// FIRST qualitative severity rating. The caller owns the vector: where it
// is stored and who fills it in are the outer shell's concern.
//
// The scoring engine is github.com/pandatix/go-cvss/40 (MIT). This package
// wraps it so callers pass a raw vector and get the score, the rating and
// the normalized vector back. Official FIRST vectors under testdata keep
// the wrapper honest against FIRST's own calculator. This repository is
// distributed with 4zrcin under AGPL-3.0.
package cvss

import (
	"errors"
	"fmt"
	"math"
	"strings"

	go40 "github.com/pandatix/go-cvss/40"
)

// Rating is the closed five-state qualitative severity from the FIRST
// specification. The zero value is RatingNone, matching a 0.0 score.
type Rating int8

const (
	RatingNone Rating = iota
	RatingLow
	RatingMedium
	RatingHigh
	RatingCritical
)

func (r Rating) String() string {
	switch r {
	case RatingNone:
		return "none"
	case RatingLow:
		return "low"
	case RatingMedium:
		return "medium"
	case RatingHigh:
		return "high"
	case RatingCritical:
		return "critical"
	default:
		return "invalid"
	}
}

// Score is the outcome for one valid vector. The zero value is not a valid
// outcome: a Score only exists as the return of Evaluate.
type Score struct {
	vector string
	value  float64
	rating Rating
}

// Vector returns the normalized vector string, as the underlying library
// renders it: metrics at their default value are dropped, so E:X does not
// survive normalization while E:U does.
func (s Score) Vector() string { return s.vector }

// Value returns the score rounded to one decimal.
func (s Score) Value() float64 { return s.value }

// Rating returns the qualitative severity band for Value.
func (s Score) Rating() Rating { return s.rating }

// Evaluate parses a CVSS 4.0 vector string and returns its score. A vector
// with a missing or wrong prefix, a missing mandatory metric, an invalid
// value or an unknown metric is an error paired with the zero Score, never
// a defaulted score. A value problem names the metric and the value — the
// operator sees one sentence and knows what to fix — while structural
// problems (prefix, ordering, missing metrics) keep the library's own error.
func Evaluate(vector string) (Score, error) {
	parsed, err := go40.ParseVector(vector)
	if err != nil {
		return Score{}, fmt.Errorf("cvss: invalid vector: %w", locateInvalidMetric(vector, err))
	}
	// The library already rounds up to one decimal per the specification;
	// rounding again kills float residue like 6.9000000000000004 so the
	// value compares equal to the decimal literal it claims to be.
	value := math.Round(parsed.Score()*10) / 10
	return Score{
		vector: parsed.Vector(),
		value:  value,
		rating: ratingFor(value),
	}, nil
}

// ratingFor maps the FIRST qualitative bands: none 0.0, low 0.1-3.9,
// medium 4.0-6.9, high 7.0-8.9, critical 9.0-10.0.
func ratingFor(value float64) Rating {
	switch {
	case value >= 9.0:
		return RatingCritical
	case value >= 7.0:
		return RatingHigh
	case value >= 4.0:
		return RatingMedium
	case value >= 0.1:
		return RatingLow
	default:
		return RatingNone
	}
}

// locateInvalidMetric pinpoints a value problem by feeding each ABV:VALUE
// segment to the library's own CVSS40.Set: ParseVector only says "invalid
// metric value", Set rejects exactly the values the specification refuses, so
// the whitelist lives in one place. A segment the library calls an unknown
// metric reports as unknown; anything else that fails a segment reports as an
// invalid value. When every segment passes Set on its own, the failure is
// structural (prefix, ordering, missing metrics) and the original parse error
// stands — no segment is to blame.
func locateInvalidMetric(vector string, parseErr error) error {
	// 定位只在有正确前缀的向量上做：没有前缀是结构性问题，切出来的第一段
	// 会把 "CVSS" 当度量点名，那是误导。
	body, ok := strings.CutPrefix(vector, "CVSS:4.0/")
	if !ok {
		return parseErr
	}
	for _, segment := range strings.Split(body, "/") {
		abv, value, found := strings.Cut(segment, ":")
		if !found || abv == "" {
			continue
		}
		var probe go40.CVSS40
		if err := probe.Set(abv, value); err != nil {
			var unknown *go40.ErrInvalidMetric
			if errors.As(err, &unknown) {
				return fmt.Errorf("metric %s is unknown", abv)
			}
			return fmt.Errorf("metric %s has invalid value %q", abv, value)
		}
	}
	return parseErr
}
