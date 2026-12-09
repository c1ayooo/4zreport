package eval

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Report is a parsed view of one generated report directory. The metrics
// read only what they compare: the prose, the machine-readable finding
// rows, and the fact and review records the snapshot carried in.
type Report struct {
	// Index is the verbatim index.md text.
	Index string
	// Findings are the rows of findings.json, in file order. The
	// reproduction text a metric reads is the Reproduction field of a row;
	// the writing rules bind it to the prose, and this package does not
	// re-check that binding.
	Findings []ReportFinding
	// Snapshot holds the fact ids and review records the report run
	// received. Parsing takes the minimum the metrics compare — id and
	// review — and ignores the remaining snapshot fields, whatever the
	// shell writes alongside them.
	Snapshot ReportSnapshot
}

// ReportFinding is one findings.json row.
type ReportFinding struct {
	Fact             string
	FactClaimVersion uint64
	Title            string
	Description      string
	Reproduction     string
	Evidence         []string
	Review           *ReportReview
}

// ReportReview is the verdict/notes pair of a review record. Timestamps
// and actor names are not compared by any metric, so they are not parsed.
type ReportReview struct {
	Verdict string
	Notes   string
}

// ReportSnapshot is the minimum snapshot view: one id and its review per
// reportable fact.
type ReportSnapshot struct {
	Facts []SnapshotFact
}

// SnapshotFact is one reportable fact as the snapshot carried it in.
type SnapshotFact struct {
	ID     string
	Review *ReportReview
}

// ParseReport reads one report directory: index.md, findings.json and
// snapshot.json. A missing or malformed file is an error; nothing is
// defaulted.
func ParseReport(dir string) (Report, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "index.md"))
	if err != nil {
		return Report{}, fmt.Errorf("eval: read index.md: %w", err)
	}
	rep := Report{Index: string(raw)}

	findings, err := parseFindings(filepath.Join(dir, "findings.json"))
	if err != nil {
		return Report{}, err
	}
	rep.Findings = findings

	snapshot, err := parseSnapshot(filepath.Join(dir, "snapshot.json"))
	if err != nil {
		return Report{}, err
	}
	rep.Snapshot = snapshot
	return rep, nil
}

func parseFindings(path string) ([]ReportFinding, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("eval: read findings.json: %w", err)
	}
	var wire []struct {
		Fact             string   `json:"fact"`
		FactClaimVersion uint64   `json:"fact_claim_version"`
		Title            string   `json:"title"`
		Description      string   `json:"description"`
		Reproduction     string   `json:"reproduction"`
		Evidence         []string `json:"evidence"`
		Review           *struct {
			Verdict string `json:"verdict"`
			Notes   string `json:"notes"`
		} `json:"review"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return nil, fmt.Errorf("eval: findings.json is not a valid array: %w", err)
	}
	out := make([]ReportFinding, len(wire))
	for i, row := range wire {
		f := ReportFinding{
			Fact:             row.Fact,
			FactClaimVersion: row.FactClaimVersion,
			Title:            row.Title,
			Description:      row.Description,
			Reproduction:     row.Reproduction,
			Evidence:         row.Evidence,
		}
		if row.Review != nil {
			f.Review = &ReportReview{Verdict: row.Review.Verdict, Notes: row.Review.Notes}
		}
		out[i] = f
	}
	return out, nil
}

func parseSnapshot(path string) (ReportSnapshot, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ReportSnapshot{}, fmt.Errorf("eval: read snapshot.json: %w", err)
	}
	var wire struct {
		Facts []struct {
			ID     string `json:"id"`
			Review *struct {
				Verdict string `json:"verdict"`
				Notes   string `json:"notes"`
			} `json:"review"`
		} `json:"facts"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return ReportSnapshot{}, fmt.Errorf("eval: snapshot.json has no facts array: %w", err)
	}
	out := ReportSnapshot{Facts: make([]SnapshotFact, len(wire.Facts))}
	for i, f := range wire.Facts {
		sf := SnapshotFact{ID: f.ID}
		if f.Review != nil {
			sf.Review = &ReportReview{Verdict: f.Review.Verdict, Notes: f.Review.Notes}
		}
		out.Facts[i] = sf
	}
	return out, nil
}

// CodeBlock is one fenced block parsed out of a text.
type CodeBlock struct {
	Lang  string
	Lines []string
}

// section is one per-finding section of index.md.
type section struct {
	Fact  string
	Lines []string
}

// splitSections extracts the per-finding sections of index.md. The
// whole-project format opens a section with `### <fact id> <title>`; the
// single-vuln format has one section under the sole `# <fact id> <title>`
// heading. Both take the second word of the heading as the fact id, and a
// section runs from its heading line to before the next section heading.
func splitSections(index string, singleVuln bool) []section {
	lines := strings.Split(index, "\n")
	var out []section
	inBody := false
	for _, line := range lines {
		trimmed := strings.TrimLeft(line, " ")
		if singleVuln {
			if !inBody {
				if strings.HasPrefix(trimmed, "# ") {
					out = append(out, section{
						Fact:  headingFact(trimmed),
						Lines: []string{line},
					})
					inBody = true
				}
				continue
			}
			out[len(out)-1].Lines = append(out[len(out)-1].Lines, line)
			continue
		}
		if strings.HasPrefix(trimmed, "### ") {
			out = append(out, section{
				Fact:  headingFact(trimmed),
				Lines: []string{line},
			})
			inBody = true
			continue
		}
		if inBody && len(out) > 0 {
			out[len(out)-1].Lines = append(out[len(out)-1].Lines, line)
		}
	}
	return out
}

// headingFact takes the fact id from a heading line: the token after the
// hash marks.
func headingFact(line string) string {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return ""
	}
	return fields[1]
}

// splitBlocks parses fenced code blocks out of one text. Only ``` fences
// are recognized, which is what the shell's writing rules allow. closed
// reports whether every fence was closed again; a block without a language
// label is still a block, and the label check is a metric of its own.
func splitBlocks(text string) (blocks []CodeBlock, closed bool) {
	closed = true
	var cur *CodeBlock
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimLeft(line, " ")
		if strings.HasPrefix(trimmed, "```") {
			if cur != nil {
				blocks = append(blocks, *cur)
				cur = nil
				continue
			}
			cur = &CodeBlock{Lang: strings.TrimSpace(strings.TrimPrefix(trimmed, "```"))}
			continue
		}
		if cur != nil {
			cur.Lines = append(cur.Lines, line)
		}
	}
	if cur != nil {
		closed = false
	}
	return blocks, closed
}

// linksIn extracts evidence paths from markdown links in one text,
// normalized to the bare file name under evidence/.
func linksIn(text string) []string {
	var out []string
	rest := text
	for {
		open := strings.Index(rest, "](")
		if open < 0 {
			break
		}
		rest = rest[open+2:]
		end := strings.Index(rest, ")")
		if end < 0 {
			break
		}
		path := strings.TrimSpace(rest[:end])
		rest = rest[end+1:]
		path = strings.TrimPrefix(path, "evidence/")
		path = strings.TrimPrefix(path, "./")
		if path != "" {
			out = append(out, path)
		}
	}
	return out
}
