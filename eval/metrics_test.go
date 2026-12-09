package eval

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testPolicy is the whole-project writing policy the report fixtures were
// written against: the ten-section skeleton's mandatory segments and 120
// lines per finding — the same numbers cmd/zrcin-report-eval ships.
var testPolicy = Policy{
	RequiredSections: []string{"等级与定级依据", "类型与 CWE", "影响资产", "描述", "复现步骤", "危害", "修复建议", "核验记录"},
	PerFindingLines:  200,
}

func loadSample(t *testing.T, id string) Sample {
	t.Helper()
	s, err := Load(id)
	if err != nil {
		t.Fatalf("Load(%q): %v", id, err)
	}
	return s
}

func parseDir(t *testing.T, name string) Report {
	t.Helper()
	rep, err := ParseReport(filepath.Join("testdata", "reports", name))
	if err != nil {
		t.Fatalf("ParseReport(%q): %v", name, err)
	}
	return rep
}

func metricByName(t *testing.T, metrics []Metric, name string) Metric {
	t.Helper()
	for _, m := range metrics {
		if m.Name == name {
			return m
		}
	}
	t.Fatalf("metric %q missing from %v", name, metricNames(metrics))
	return Metric{}
}

func metricNames(metrics []Metric) []string {
	out := make([]string, len(metrics))
	for i, m := range metrics {
		out[i] = m.Name
	}
	return out
}

// The pass fixture must pass every deciding metric and carry no advisory
// hints, because it cites all evidence files and covers them all.
func TestEvaluatePassFixture(t *testing.T) {
	rep := parseDir(t, "pass")
	metrics := Evaluate(rep, loadSample(t, "idor"), testPolicy)
	if want := []string{
		"findings_structure", "fenced_code", "reproduction_verbatim",
		"reproduction_coverage", "uncovered_evidence", "evidence_links",
		"review_transcribed",
	}; strings.Join(metricNames(metrics), ",") != strings.Join(want, ",") {
		t.Fatalf("metric order = %v, want %v", metricNames(metrics), want)
	}
	for _, m := range metrics {
		if !m.Pass {
			t.Fatalf("%s should pass, detail: %s", m.Name, m.Detail)
		}
	}
}

// Every metric needs a fixture that fails it and only it; the bogus
// request fails both the verbatim and the coverage metric, since the line
// is neither locatable nor a backed citation.
func TestEvaluateFailingFixtures(t *testing.T) {
	cases := []struct {
		dir     string
		sample  string
		failing []string
		// uncoveredFail is the expected state of the advisory metric: the
		// fixtures whose findings list fewer evidence files than the
		// sample carries leave evidence uncited.
		uncoveredFail bool
	}{
		{"bad-structure", "idor", []string{"findings_structure"}, false},
		{"overlong", "idor", []string{"findings_structure"}, false},
		{"unclosed", "idor", []string{"fenced_code"}, false},
		{"unlabeled", "idor", []string{"fenced_code"}, false},
		{"fabricated", "idor", []string{"reproduction_verbatim"}, false},
		{"bogus-request", "idor", []string{"reproduction_verbatim", "reproduction_coverage"}, false},
		{"link-mismatch", "idor", []string{"evidence_links"}, false},
		{"altered-review", "idor", []string{"review_transcribed"}, false},
		{"non-http-pass", "non-http", nil, false},
		// The fabricated command line is unlocatable for both metrics that
		// read reproduction lines: they share one source and the coverage
		// pool is a superset of one finding's evidence. The fixture proves
		// coverage names the fake command; verbatim failing alongside is
		// the expected behaviour, not an accident.
		{"fake-command", "non-http", []string{"reproduction_verbatim", "reproduction_coverage"}, false},
	}
	for _, c := range cases {
		t.Run(c.dir, func(t *testing.T) {
			rep := parseDir(t, c.dir)
			metrics := Evaluate(rep, loadSample(t, c.sample), testPolicy)
			for _, m := range metrics {
				if m.Advisory {
					if m.Pass == c.uncoveredFail {
						t.Fatalf("advisory %s pass state = %v, want %v", m.Name, m.Pass, !c.uncoveredFail)
					}
					continue
				}
				shouldFail := false
				for _, name := range c.failing {
					if m.Name == name {
						shouldFail = true
					}
				}
				if shouldFail {
					if m.Pass {
						t.Fatalf("%s should fail", m.Name)
					}
					if m.Detail == "" {
						t.Fatalf("%s fails without a detail", m.Name)
					}
				} else if !m.Pass {
					t.Fatalf("%s should pass, detail: %s", m.Name, m.Detail)
				}
			}
		})
	}
}

// The single-vuln format has one section under a level-1 heading, and the
// line limit applies to the whole report.
func TestEvaluateSingleVulnPolicy(t *testing.T) {
	rep := parseDir(t, "single")
	policy := Policy{
		RequiredSections: testPolicy.RequiredSections,
		PerFindingLines:  200,
		SingleVuln:       true,
	}
	metrics := Evaluate(rep, loadSample(t, "idor"), policy)
	for _, m := range metrics {
		if !m.Pass {
			t.Fatalf("%s should pass, detail: %s", m.Name, m.Detail)
		}
	}
	// The same fixture under the whole-project policy has no ### sections,
	// so the structure metric must fail: the fact never appears as a
	// section heading.
	metrics = Evaluate(rep, loadSample(t, "idor"), testPolicy)
	m := metricByName(t, metrics, "findings_structure")
	if m.Pass {
		t.Fatal("single-vuln fixture should fail the whole-project structure metric")
	}
}

// The whole-project line limit bites before the single-vuln one: the
// overlong fixture exceeds 200 lines per section.
func TestEvaluateLineLimitDetail(t *testing.T) {
	rep := parseDir(t, "overlong")
	metrics := Evaluate(rep, loadSample(t, "idor"), testPolicy)
	m := metricByName(t, metrics, "findings_structure")
	if m.Pass {
		t.Fatal("overlong fixture should fail")
	}
	if !strings.Contains(m.Detail, "超过上限 200") {
		t.Fatalf("detail does not name the limit: %s", m.Detail)
	}
}

// A report directory that misses any of the three files, or carries a
// malformed one, is an error — never a defaulted report.
func TestParseReportErrors(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.md"), []byte("# x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseReport(dir); err == nil {
		t.Fatal("missing findings.json should be an error")
	}
	if err := os.WriteFile(filepath.Join(dir, "findings.json"), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseReport(dir); err == nil {
		t.Fatal("malformed findings.json should be an error")
	}
	if err := os.WriteFile(filepath.Join(dir, "findings.json"), []byte("[]"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseReport(dir); err == nil {
		t.Fatal("missing snapshot.json should be an error")
	}
	if _, err := ParseReport(filepath.Join("testdata", "reports", "no-such-dir")); err == nil {
		t.Fatal("missing report directory should be an error")
	}
}

// Every sample needs one all-pass fixture: it proves each sample's
// evidence can be cited verbatim, and each fixture is checked with that
// sample's own corpus. A sample that cannot produce an all-pass report is
// a corpus or metric problem, not something to paper over.
func TestEvaluateAllSamplesHavePassFixture(t *testing.T) {
	fixtures := map[string]string{
		"idor":        "pass",
		"injection":   "injection-pass",
		"session":     "session-pass",
		"concurrency": "concurrency-pass",
		"incomplete":  "incomplete-pass",
		"non-http":    "non-http-pass",
	}
	for id, dir := range fixtures {
		t.Run(id, func(t *testing.T) {
			rep := parseDir(t, dir)
			metrics := Evaluate(rep, loadSample(t, id), testPolicy)
			for _, m := range metrics {
				if !m.Pass {
					t.Fatalf("%s should pass, detail: %s", m.Name, m.Detail)
				}
			}
		})
	}
}

// Short citations are counted, not judged: the non-http fixture cites the
// two-rune `id` command and still passes, with the detail naming the
// unverifiable citation; the fake-command fixture keeps the prefix while
// naming the fabricated command.
func TestCoverageReportsUncheckedCitations(t *testing.T) {
	rep := parseDir(t, "non-http-pass")
	m := metricByName(t, Evaluate(rep, loadSample(t, "non-http"), testPolicy), "reproduction_coverage")
	if !m.Pass {
		t.Fatalf("short citation must not fail coverage, detail: %s", m.Detail)
	}
	if !strings.HasPrefix(m.Detail, "3 个引用短于核验下限,未检;") {
		t.Fatalf("detail should report the unchecked citations first: %s", m.Detail)
	}

	rep = parseDir(t, "fake-command")
	m = metricByName(t, Evaluate(rep, loadSample(t, "non-http"), testPolicy), "reproduction_coverage")
	if m.Pass {
		t.Fatalf("fabricated command must fail coverage")
	}
	if !strings.HasPrefix(m.Detail, "3 个引用短于核验下限,未检;") {
		t.Fatalf("detail should keep the unchecked prefix: %s", m.Detail)
	}
	if !strings.Contains(m.Detail, "cat /tmp/report-eval/backups/nonexistent-secret.txt") {
		t.Fatalf("detail should name the fabricated command: %s", m.Detail)
	}
}

// evidence_links 必须同时发现「正文多出」与「正文缺少」：link-mismatch 夹具
// 的正文少引一份样本证据（E04-response.txt），指标要点名它。此前的比较循环
// 对 want 侧没有剥 evidence/ 前缀，键查不进计数表，「正文缺少」从未触发——
// 少引证据的报告一直测不出来。
func TestEvidenceLinksFindsMissingSectionLinks(t *testing.T) {
	rep := parseDir(t, "link-mismatch")
	m := metricByName(t, Evaluate(rep, loadSample(t, "idor"), testPolicy), "evidence_links")
	if m.Pass {
		t.Fatalf("a section that omits a cited evidence file must fail, detail: %q", m.Detail)
	}
	if !strings.Contains(m.Detail, "正文缺少 E04-response.txt") {
		t.Fatalf("detail must name the missing file: %q", m.Detail)
	}
}
