package cvss

import (
	"bufio"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
)

// The official FIRST vectors in testdata are an independent source: the
// expected score and severity come verbatim from the FIRST cvss-resources
// files, not from the go-cvss library's own tests. Every row must agree
// with Evaluate, or this package does not implement FIRST's calculator.
func TestEvaluateMatchesOfficialVectors(t *testing.T) {
	rows := readOfficialVectors(t)
	if len(rows) < 10 {
		t.Fatalf("testdata holds %d official vectors, want at least 10", len(rows))
	}
	for _, row := range rows {
		s, err := Evaluate(row.vector)
		if err != nil {
			t.Fatalf("Evaluate(%s) returned error: %v", row.vector, err)
		}
		if s.Value() != row.score {
			t.Fatalf("Evaluate(%s).Value() = %v, want %v", row.vector, s.Value(), row.score)
		}
		wantRating, ok := ratingByName(row.severity)
		if !ok {
			t.Fatalf("testdata row has unknown severity %q", row.severity)
		}
		if s.Rating() != wantRating {
			t.Fatalf("Evaluate(%s).Rating() = %v, want %v", row.vector, s.Rating(), wantRating)
		}
	}
}

// Each qualitative rating boundary must land on the FIRST band: none 0.0,
// low 0.1-3.9, medium 4.0-6.9, high 7.0-8.9, critical 9.0-10.0. The 0.1
// and 3.9 rows keep E:U because FIRST's own files have no E:X vector at
// those scores; the score itself still matches the official record.
func TestEvaluateRatingBoundaries(t *testing.T) {
	boundary := func(name, vector string, score float64, rating Rating) {
		t.Run(name, func(t *testing.T) {
			s, err := Evaluate(vector)
			if err != nil {
				t.Fatalf("Evaluate returned error: %v", err)
			}
			if s.Value() != score {
				t.Fatalf("value = %v, want %v", s.Value(), score)
			}
			if s.Rating() != rating {
				t.Fatalf("rating = %v, want %v", s.Rating(), rating)
			}
		})
	}
	boundary("none-lower-0.0", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N/E:X", 0.0, RatingNone)
	boundary("low-lower-0.1", "CVSS:4.0/AV:A/AC:L/AT:P/PR:L/UI:P/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L/E:U", 0.1, RatingLow)
	boundary("low-upper-3.9", "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:L/VA:N/SC:H/SI:N/SA:N/E:U", 3.9, RatingLow)
	boundary("medium-lower-4.0", "CVSS:4.0/AV:N/AC:L/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:H/SI:N/SA:N/E:X", 4.0, RatingMedium)
	boundary("medium-upper-6.9", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L/E:X", 6.9, RatingMedium)
	boundary("high-lower-7.0", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:L/VA:L/SC:L/SI:L/SA:L/E:X", 7.0, RatingHigh)
	boundary("high-upper-8.9", "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:N/VA:N/SC:H/SI:N/SA:N/E:X", 8.9, RatingHigh)
	boundary("critical-lower-9.0", "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:H/SC:H/SI:N/SA:N/E:X", 9.0, RatingCritical)
	boundary("critical-upper-10.0", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:X", 10.0, RatingCritical)
}

// An invalid vector must come back as an error and a zero Score, never a
// silently defaulted score.
func TestEvaluateInvalidVectorsAreErrors(t *testing.T) {
	cases := []struct {
		name   string
		vector string
	}{
		{"missing prefix", "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"},
		{"wrong prefix", "CVSS:3.1/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"},
		{"missing metric", "CVSS:4.0/AV:N/AC:L/AT:N"},
		{"invalid value", "CVSS:4.0/AV:Q/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"},
		{"unknown metric", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/ZZ:X"},
		{"lowercase value", "CVSS:4.0/AV:n/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"},
		{"empty", ""},
	}
	for _, c := range cases {
		s, err := Evaluate(c.vector)
		if err == nil {
			t.Fatalf("%s: want error, got score %v", c.name, s.Value())
		}
		if s != (Score{}) {
			t.Fatalf("%s: want zero Score, got %+v", c.name, s)
		}
	}
}

// The normalized vector comes back with the default-valued E:X metric
// dropped, exactly as the underlying library normalizes; non-default
// values are kept.
func TestEvaluateNormalizedVector(t *testing.T) {
	s, err := Evaluate("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:X")
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if got, want := s.Vector(), "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"; got != want {
		t.Fatalf("normalized vector = %q, want %q", got, want)
	}
	s, err = Evaluate("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:U")
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if got, want := s.Vector(), "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:U"; got != want {
		t.Fatalf("normalized vector = %q, want %q", got, want)
	}
}

// The score is one decimal at most: no raw float residue such as 6.9
// arriving as 6.9000000000000004.
func TestEvaluateValueHasOneDecimal(t *testing.T) {
	s, err := Evaluate("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L/E:X")
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if s.Value() != math.Round(s.Value()*10)/10 {
		t.Fatalf("value %v carries more than one decimal", s.Value())
	}
}

// Rating.String must cover exactly the closed five-state enum.
func TestRatingString(t *testing.T) {
	cases := map[Rating]string{
		RatingNone:     "none",
		RatingLow:      "low",
		RatingMedium:   "medium",
		RatingHigh:     "high",
		RatingCritical: "critical",
		Rating(42):     "invalid",
	}
	for r, want := range cases {
		if got := r.String(); got != want {
			t.Fatalf("Rating(%d).String() = %q, want %q", int(r), got, want)
		}
	}
}

type officialRow struct {
	vector   string
	score    float64
	severity string
}

func readOfficialVectors(t *testing.T) []officialRow {
	t.Helper()
	f, err := os.Open("testdata/official_vectors.tsv")
	if err != nil {
		t.Fatalf("open testdata: %v", err)
	}
	defer f.Close()
	var rows []officialRow
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) != 3 {
			t.Fatalf("testdata line %q is not vector\\tscore\\tseverity", line)
		}
		score, err := strconv.ParseFloat(parts[1], 64)
		if err != nil {
			t.Fatalf("testdata score %q: %v", parts[1], err)
		}
		rows = append(rows, officialRow{vector: parts[0], score: score, severity: parts[2]})
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan testdata: %v", err)
	}
	return rows
}

func ratingByName(name string) (Rating, bool) {
	switch strings.ToLower(name) {
	case "none":
		return RatingNone, true
	case "low":
		return RatingLow, true
	case "medium":
		return RatingMedium, true
	case "high":
		return RatingHigh, true
	case "critical":
		return RatingCritical, true
	default:
		return 0, false
	}
}

// 取值不合法的向量必须点名是哪个度量、哪个取值：操作员在界面上只看得到这一
// 句错误，"invalid metric value" 让人逐个度量去猜。定位用底层库自己的
// Set（白名单在库里有且只有一份，这里不抄）。结构性问题（缺前缀、缺必需
// 度量）不点名度量——没有哪一段是坏的。
func TestEvaluateNamesTheInvalidMetric(t *testing.T) {
	base := "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	cases := []struct {
		name       string
		vector     string
		wantMetric string // 空串 = 保持 ParseVector 的原错误，不点名度量
	}{
		{"bad value", "CVSS:4.0/" + strings.Replace(base, "AV:N", "AV:x", 1), `metric AV has invalid value "x"`},
		{"bad value late", "CVSS:4.0/" + strings.Replace(base, "SA:N", "SA:maybe", 1), `metric SA has invalid value "maybe"`},
		{"unknown metric", "CVSS:4.0/" + base + "/XX:Y", "metric XX is unknown"},
		{"wrong prefix", "CVSS:3.1/" + base, ""},
		{"missing mandatory metric", "CVSS:4.0/AV:N/AC:L", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Evaluate(tc.vector)
			if err == nil {
				t.Fatalf("Evaluate(%q) should fail", tc.vector)
			}
			if !strings.HasPrefix(err.Error(), "cvss: invalid vector: ") {
				t.Fatalf("error should keep the wrapper prefix, got %q", err.Error())
			}
			if tc.wantMetric == "" {
				if strings.Contains(err.Error(), "metric ") {
					t.Fatalf("structural failure must not name a metric, got %q", err.Error())
				}
				return
			}
			if !strings.Contains(err.Error(), tc.wantMetric) {
				t.Fatalf("error %q should name %q", err.Error(), tc.wantMetric)
			}
		})
	}
}
