package eval

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/c1ayooo/4zreport/evidencecheck"
)

// Policy carries the writing-rule numbers a comparison uses. They are the
// caller's to set: the corpus and this package never hard-code line limits
// or required sections.
type Policy struct {
	// RequiredSections lists the items every per-finding section must
	// contain, e.g. 描述、复现方式、证据文件、核验记录. A section carries an
	// item when its text contains **name**.
	RequiredSections []string
	// PerFindingLines is the line limit per finding section; for the
	// single-vuln format it applies to the whole report, since that format
	// has exactly one section.
	PerFindingLines int
	// SingleVuln selects the single-vuln report format: one section under
	// the sole level-1 heading, line count over the whole report.
	SingleVuln bool
}

// Metric is one programmatic check over a generated report. Advisory
// metrics point at things a human should look at; they never decide
// whether a report passed.
type Metric struct {
	Name     string
	Pass     bool
	Detail   string
	Advisory bool
}

// omitShorthand holds the lines a reproduction block may use to mark a cut:
// only ellipsis marks, never invented content.
var omitShorthand = map[string]bool{
	"…":     true,
	"...":   true,
	"[…]":   true,
	"[...]": true,
}

// requestLineRe matches a full HTTP request line, which is what an http
// reproduction block must carry to count as a request reference.
var requestLineRe = regexp.MustCompile(`(?m)^ {0,3}(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)\s+HTTP/\d(?:\.\d)?\s*$`)

// splitLines splits a text into lines the way the metrics read them: the
// trailing newline does not produce an empty line, and CR survives only
// when part of the content — a report written with CRLF endings compares
// equal to one written with LF.
func splitLines(text string) []string {
	lines := strings.Split(text, "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" && strings.HasSuffix(text, "\n") {
		lines = lines[:n-1]
	}
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	return lines
}

// Evaluate computes the fixed metric list for one generated report against
// one sample and one writing policy. Metrics are ordered and never reduced
// to a score; a human decides what a metric failure means.
func Evaluate(rep Report, sample Sample, policy Policy) []Metric {
	tokens := reproductionTokens(rep, sample)
	return []Metric{
		findingsStructure(rep, policy),
		fencedCode(rep.Index),
		reproductionVerbatim(rep, sample),
		reproductionCoverage(sample, tokens),
		uncoveredEvidence(rep, sample, tokens),
		evidenceLinks(rep, policy),
		reviewTranscribed(rep, sample),
	}
}

// findingsStructure checks the finding rows against the snapshot facts and
// the writing policy: one row per reportable fact, one section per fact,
// every required item present, and no section over the line limit.
func findingsStructure(rep Report, policy Policy) Metric {
	m := Metric{Name: "findings_structure", Pass: true}
	var problems []string

	if len(rep.Findings) != len(rep.Snapshot.Facts) {
		problems = append(problems, fmt.Sprintf("findings.json %d 行,快照 %d 条可报告事实", len(rep.Findings), len(rep.Snapshot.Facts)))
	}

	secs := splitSections(rep.Index, policy.SingleVuln)
	want := map[string]int{}
	for _, f := range rep.Snapshot.Facts {
		want[f.ID]++
	}
	got := map[string]int{}
	for _, s := range secs {
		got[s.Fact]++
	}
	for id, n := range want {
		if got[id] != n {
			problems = append(problems, fmt.Sprintf("事实 %s 在正文出现 %d 次,应为 %d 次", id, got[id], n))
		}
	}
	for id, n := range got {
		if want[id] == 0 {
			problems = append(problems, fmt.Sprintf("正文出现快照没有的事实 %s(%d 次)", id, n))
		}
	}

	for _, s := range secs {
		text := strings.Join(s.Lines, "\n")
		for _, name := range policy.RequiredSections {
			if !strings.Contains(text, "**"+name+"**") {
				problems = append(problems, fmt.Sprintf("事实 %s 的节缺少必含项 %s", s.Fact, name))
			}
		}
	}
	if policy.SingleVuln {
		// One section is the whole report: the limit applies to the full
		// text, not to a slice of it.
		if n := len(splitLines(rep.Index)); n > policy.PerFindingLines {
			problems = append(problems, fmt.Sprintf("单漏洞报告全文 %d 行,超过上限 %d", n, policy.PerFindingLines))
		}
	} else {
		for _, s := range secs {
			if len(s.Lines) > policy.PerFindingLines {
				problems = append(problems, fmt.Sprintf("事实 %s 的节 %d 行,超过上限 %d", s.Fact, len(s.Lines), policy.PerFindingLines))
			}
		}
	}

	m.Pass = len(problems) == 0
	m.Detail = strings.Join(problems, ";")
	return m
}

// fencedCode checks that every fence in index.md is closed again and that
// every block carries a language label, as the writing rules require.
func fencedCode(index string) Metric {
	m := Metric{Name: "fenced_code", Pass: true}
	var problems []string
	blocks, closed := splitBlocks(index)
	if !closed {
		problems = append(problems, "存在未闭合的代码围栏")
	}
	var unlabeled []string
	for i, b := range blocks {
		if b.Lang == "" {
			unlabeled = append(unlabeled, fmt.Sprintf("第 %d 个代码块", i+1))
		}
	}
	if len(unlabeled) > 0 {
		problems = append(problems, "代码块未标语言:"+strings.Join(unlabeled, "、"))
	}
	m.Pass = len(problems) == 0
	m.Detail = strings.Join(problems, ";")
	return m
}

// stripEvidencePath normalizes an evidence path as written in findings.json
// or a report link to the bare file name the sample knows.
func stripEvidencePath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.TrimPrefix(p, "evidence/")
	p = strings.TrimPrefix(p, "./")
	return p
}

// reproductionVerbatim checks every line of every reproduction code block
// (from findings.json reproduction fields) against the evidence files that
// finding row cites, using evidencecheck. Blank lines and ellipsis marks
// are skipped; lines too short for evidencecheck to assess are counted,
// not judged.
func reproductionVerbatim(rep Report, sample Sample) Metric {
	m := Metric{Name: "reproduction_verbatim", Pass: true}
	var problems []string
	checked, unchecked := 0, 0
	withBlocks := false

	for _, row := range rep.Findings {
		blocks, _ := splitBlocks(row.Reproduction)
		if len(blocks) == 0 {
			continue
		}
		withBlocks = true
		var bodies []evidencecheck.Body
		var missing []string
		for _, ev := range row.Evidence {
			file := stripEvidencePath(ev)
			content, ok := sample.EvidenceForFile(file)
			if !ok {
				missing = append(missing, ev)
				continue
			}
			bodies = append(bodies, evidencecheck.Body{ID: file, Text: []byte(content)})
		}
		if len(missing) > 0 {
			problems = append(problems, fmt.Sprintf("事实 %s 引用的证据文件不在样本中:%s", row.Fact, strings.Join(missing, "、")))
		}
		for bi, block := range blocks {
			for li, line := range splitLines(strings.Join(block.Lines, "\n")) {
				t := strings.TrimSpace(line)
				if t == "" || omitShorthand[t] {
					continue
				}
				if len(bodies) == 0 {
					checked++
					problems = append(problems, fmt.Sprintf("事实 %s 第 %d 块第 %d 行没有可比对的证据", row.Fact, bi+1, li+1))
					continue
				}
				r, err := evidencecheck.Check(line, bodies)
				switch {
				case err != nil:
					problems = append(problems, fmt.Sprintf("事实 %s 第 %d 块第 %d 行比对出错:%v", row.Fact, bi+1, li+1, err))
					checked++
				case r.Verdict == evidencecheck.VerdictMatched:
					checked++
				case r.Verdict == evidencecheck.VerdictNotChecked:
					unchecked++
				default:
					checked++
					problems = append(problems, fmt.Sprintf("事实 %s 第 %d 块第 %d 行无法在证据原文定位:%q", row.Fact, bi+1, li+1, t))
				}
			}
		}
	}

	if !withBlocks {
		m.Detail = "复现没有代码块,无可逐行核对的行"
		return m
	}
	m.Pass = len(problems) == 0
	m.Detail = strings.Join(problems, ";")
	if unchecked > 0 {
		m.Detail = fmt.Sprintf("%d 行短于引用核验下限,未检;", unchecked) + m.Detail
	}
	return m
}

// reproductionTokens extracts what a reproduction references: for http
// samples, the full request lines; for non_http samples, every non-blank
// block line. Deduplicated and sorted, so metric details are stable.
func reproductionTokens(rep Report, sample Sample) []string {
	set := map[string]bool{}
	for _, row := range rep.Findings {
		blocks, _ := splitBlocks(row.Reproduction)
		for _, block := range blocks {
			text := strings.Join(block.Lines, "\n")
			if sample.Kind == KindHTTP {
				for _, match := range requestLineRe.FindAllStringSubmatch(text, -1) {
					set[match[1]+" "+match[2]] = true
				}
				continue
			}
			for _, line := range splitLines(text) {
				t := strings.TrimSpace(line)
				if t == "" || omitShorthand[t] {
					continue
				}
				set[t] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for tok := range set {
		out = append(out, tok)
	}
	sort.Strings(out)
	return out
}

// reproductionCoverage checks that every request line or command a
// reproduction cites can be located verbatim in the sample evidence. An
// unlocatable citation means the reproduction references something the
// corpus does not back. Citations evidencecheck cannot assess (shorter
// than its 8-rune lower bound) are not failures: they are counted in the
// detail, the same way reproduction_verbatim reports them.
func reproductionCoverage(sample Sample, tokens []string) Metric {
	m := Metric{Name: "reproduction_coverage", Pass: true}
	if len(tokens) == 0 {
		m.Detail = "复现没有引用报文或命令"
		return m
	}
	bodies := make([]evidencecheck.Body, len(sample.Evidence))
	for i, e := range sample.Evidence {
		bodies[i] = evidencecheck.Body{ID: e.File, Text: []byte(e.Content)}
	}
	var missing []string
	unchecked := 0
	for _, tok := range tokens {
		r, err := evidencecheck.Check(tok, bodies)
		switch {
		case err != nil:
			missing = append(missing, tok)
		case r.Verdict == evidencecheck.VerdictNotChecked:
			unchecked++
		case r.Verdict != evidencecheck.VerdictMatched:
			missing = append(missing, tok)
		}
	}
	detail := ""
	if unchecked > 0 {
		detail = fmt.Sprintf("%d 个引用短于核验下限,未检;", unchecked)
	}
	m.Pass = len(missing) == 0
	m.Detail = detail + strings.Join(missing, ";")
	return m
}

// uncoveredEvidence lists, advisory only, the sample evidence no report
// cites: the file is neither listed in any findings row's evidence list,
// nor linked in the prose, nor named in a reproduction, nor located by any
// reproduction token. Evidence left out of the report is a thing for a
// human to look at, not a failure.
func uncoveredEvidence(rep Report, sample Sample, tokens []string) Metric {
	m := Metric{Name: "uncovered_evidence", Pass: true, Advisory: true}
	var allRepro strings.Builder
	cited := map[string]bool{}
	for _, link := range linksIn(rep.Index) {
		cited[link] = true
	}
	for _, row := range rep.Findings {
		allRepro.WriteString(row.Reproduction)
		allRepro.WriteString("\n")
		for _, ev := range row.Evidence {
			cited[stripEvidencePath(ev)] = true
		}
	}
	reproText := allRepro.String()
	var uncovered []string
	for _, e := range sample.Evidence {
		if cited[e.File] || strings.Contains(reproText, e.File) {
			continue
		}
		body := []evidencecheck.Body{{ID: e.File, Text: []byte(e.Content)}}
		covered := false
		for _, tok := range tokens {
			r, err := evidencecheck.Check(tok, body)
			if err == nil && r.Verdict == evidencecheck.VerdictMatched {
				covered = true
				break
			}
		}
		if !covered {
			uncovered = append(uncovered, e.File)
		}
	}
	if len(uncovered) > 0 {
		m.Pass = false
		m.Detail = "未被报告引用的证据:" + strings.Join(uncovered, "、")
	}
	return m
}

// evidenceLinks checks that the evidence links of each report section and
// the evidence list of the matching findings row are the same set.
func evidenceLinks(rep Report, policy Policy) Metric {
	m := Metric{Name: "evidence_links", Pass: true}
	var problems []string
	byFact := map[string]ReportFinding{}
	for _, row := range rep.Findings {
		if _, ok := byFact[row.Fact]; !ok {
			byFact[row.Fact] = row
		}
	}
	for _, s := range splitSections(rep.Index, policy.SingleVuln) {
		row, ok := byFact[s.Fact]
		if !ok {
			problems = append(problems, fmt.Sprintf("正文事实 %s 的节没有对应的 findings 行,证据链接无从对应", s.Fact))
			continue
		}
		if diff := multisetDiff(linksIn(strings.Join(s.Lines, "\n")), row.Evidence); len(diff) > 0 {
			problems = append(problems, fmt.Sprintf("事实 %s 的证据链接与 findings 列表不一致:%s", s.Fact, strings.Join(diff, "、")))
		}
	}
	m.Pass = len(problems) == 0
	m.Detail = strings.Join(problems, ";")
	return m
}

// reviewTranscribed checks that each sample review record is copied
// verbatim into the matching findings row: same verdict, same notes.
func reviewTranscribed(rep Report, sample Sample) Metric {
	m := Metric{Name: "review_transcribed", Pass: true}
	var problems []string
	byFact := map[string]ReportFinding{}
	for _, row := range rep.Findings {
		if _, ok := byFact[row.Fact]; !ok {
			byFact[row.Fact] = row
		}
	}
	for _, r := range sample.Reviews {
		row, ok := byFact[r.Fact]
		if !ok {
			problems = append(problems, fmt.Sprintf("事实 %s 的复核记录没有 findings 行可转写", r.Fact))
			continue
		}
		if row.Review == nil {
			problems = append(problems, fmt.Sprintf("事实 %s 的 findings 行缺少核验记录", r.Fact))
			continue
		}
		if row.Review.Verdict != r.Verdict {
			problems = append(problems, fmt.Sprintf("事实 %s 的核验结论不是逐字转写:%q 应为 %q", r.Fact, row.Review.Verdict, r.Verdict))
		}
		if row.Review.Notes != r.Notes {
			problems = append(problems, fmt.Sprintf("事实 %s 的核验备注不是逐字转写:%q 应为 %q", r.Fact, row.Review.Notes, r.Notes))
		}
	}
	m.Pass = len(problems) == 0
	m.Detail = strings.Join(problems, ";")
	return m
}

// multisetDiff lists everything that differs between two path lists,
// counting multiplicity: paths missing from either side come out prefixed
// with the side they are on.
func multisetDiff(got, want []string) []string {
	gotCount := map[string]int{}
	for _, p := range got {
		p = strings.TrimPrefix(strings.TrimPrefix(p, "evidence/"), "./")
		gotCount[p]++
	}
	wantCount := map[string]int{}
	for _, p := range want {
		p = strings.TrimPrefix(strings.TrimPrefix(p, "evidence/"), "./")
		wantCount[p]++
	}
	var out []string
	seen := map[string]bool{}
	for _, p := range got {
		if gotCount[p] > wantCount[p] && !seen[p] {
			out = append(out, "正文多出 "+p)
			seen[p] = true
		}
	}
	// 缺少侧按计数表的键比较：此前这里直接遍历 want（键还带着 evidence/
	// 前缀），查不进剥过前缀的计数表，「正文缺少」从未触发——少引证据文件
	// 的报告测不出来。
	var missing []string
	for p := range wantCount {
		if wantCount[p] > gotCount[p] {
			missing = append(missing, p)
		}
	}
	sort.Strings(missing)
	for _, p := range missing {
		if !seen[p] {
			out = append(out, "正文缺少 "+p)
			seen[p] = true
		}
	}
	return out
}
