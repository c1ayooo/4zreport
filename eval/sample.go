// Package eval holds the fixed synthetic corpus for report-quality
// evaluation: six offline cases, programmatic metrics over a generated
// report, the human review record and the comparison of two runs.
//
// The corpus and the "is a comparison complete" rules are ported from
// ARTEX-Pro tools/report-eval (corpus.go and evaluate.py) by Autumn-27,
// licensed AGPL-3.0; the sample format was rewritten into a neutral shape,
// the reference reports were replaced by review guidance, and the metrics
// were reduced to what this repository checks. This repository is
// distributed with 4zrcin under AGPL-3.0.
package eval

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
)

//go:embed cases/*.json
var caseFiles embed.FS

var allowedSamples = []string{"concurrency", "idor", "incomplete", "injection", "non-http", "session"}

// Sample kinds. kind decides how reproduction text is interpreted by the
// coverage metric: http cases carry request lines, non_http cases carry
// shell commands.
const (
	KindHTTP    = "http"
	KindNonHTTP = "non_http"
)

// Sample is one fixed evaluation case in the neutral corpus format. It is
// project material the shell can later lay out into a report run, not a
// ledger file of its own.
type Sample struct {
	ID     string
	Name   string
	Kind   string
	Target string
	// Project is the synthetic project document: start, end and built-in
	// constraints, all stating that the material is offline and synthetic.
	Project ProjectDoc
	// Facts are the reportable facts of the case.
	Facts []Fact
	// Evidence is the corpus of verbatim proof texts.
	Evidence []Evidence
	// Reviews are the review records a report must transcribe verbatim;
	// the limitations of the case live in Notes.
	Reviews []SampleReview
	// Guide is reviewer-only material: what a good report must preserve,
	// must not claim, and which evidence gaps it must surface. It never
	// enters model-visible material.
	Guide Guide
	// ReferenceSHA256 is the digest of the ARTEX reference report for this
	// case, kept so a produced report identical to the reference can be
	// told apart from real model output. It is reviewer-side material.
	ReferenceSHA256 string
}

// ProjectDoc is the synthetic project document a sample carries.
type ProjectDoc struct {
	Start       string   `json:"start"`
	End         string   `json:"end"`
	Constraints []string `json:"constraints"`
}

// Fact is one reportable fact of a sample. 语料事实必须带等级（severity 与
// severity_note）和十段剖面（profile）：它们是报告骨架逐字槽位的真值来源，
// 没有剖面的事实量不出十段模板——语料不合格在 Load 处拒绝，不静默降级。
type Fact struct {
	ID           string      `json:"id"`
	Type         string      `json:"type"`
	Title        string      `json:"title"`
	Conclusion   string      `json:"conclusion"`
	Conditions   []string    `json:"conditions"`
	Severity     string      `json:"severity"`
	SeverityNote string      `json:"severity_note"`
	Profile      VulnProfile `json:"profile"`
}

// VulnProfile 是十段剖面的中性格式，键与外壳账本的 VulnDetails 一一对应
// （vuln_type / cwe / assets / urls / impact / accounts / steps / harms /
// sample / boundary / fixes），种子通道按字节直传，不存在第二套键名。
// accounts / sample / boundary 可缺（空串 = 没有这段，报告如实缺）。
type VulnProfile struct {
	VulnType string     `json:"vuln_type"`
	CWE      string     `json:"cwe"`
	Assets   []string   `json:"assets"`
	URLs     []string   `json:"urls"`
	Impact   string     `json:"impact"`
	Accounts string     `json:"accounts,omitempty"`
	Steps    []VulnStep `json:"steps"`
	Harms    []string   `json:"harms"`
	Sample   string     `json:"sample,omitempty"`
	Boundary string     `json:"boundary,omitempty"`
	Fixes    []string   `json:"fixes"`
}

// VulnStep 是一步复现：一句话标题、操作上下文、原始请求块或命令（与样本
// 证据逐字一致）、逐字结果、指向样本证据文件的引用。
type VulnStep struct {
	Title    string   `json:"title"`
	Context  string   `json:"context,omitempty"`
	Request  string   `json:"request"`
	Result   string   `json:"result,omitempty"`
	Evidence []string `json:"evidence"`
}

// Evidence is one proof text: an id, the file name it would land as in a
// report run, and the verbatim content. Content is stored with LF line
// endings, so byte-exact comparison against a report line is the same for
// CRLF and LF reports.
type Evidence struct {
	ID      string `json:"id"`
	File    string `json:"file"`
	Content string `json:"content"`
}

// SampleReview is the review record bound to one fact; Notes carries the
// limitations a report must surface.
type SampleReview struct {
	Fact    string `json:"fact"`
	Verdict string `json:"verdict"`
	Notes   string `json:"notes"`
}

// Guide is the reviewer-only material of a sample.
type Guide struct {
	MustPreserve []string `json:"must_preserve"`
	MustNotClaim []string `json:"must_not_claim"`
	EvidenceGaps []string `json:"evidence_gaps"`
}

// ModelMaterial is the slice of a sample a model may see when the shell
// lays it out into a report run: the project document, the facts, the
// evidence texts and the review records to transcribe. The review guide
// and the reference digest stay out of it by construction.
type ModelMaterial struct {
	Project  ProjectDoc     `json:"project"`
	Facts    []Fact         `json:"facts"`
	Evidence []Evidence     `json:"evidence"`
	Reviews  []SampleReview `json:"reviews"`
}

// IDs returns the fixed sample identifiers in sorted order.
func IDs() []string {
	return append([]string(nil), allowedSamples...)
}

// Load returns the full sample (reviewer's view) for one fixed id. An id
// outside the fixed list is an error, not an empty sample.
func Load(id string) (Sample, error) {
	allowed := false
	for _, candidate := range allowedSamples {
		if id == candidate {
			allowed = true
			break
		}
	}
	if !allowed {
		return Sample{}, fmt.Errorf("eval: unknown sample id %q", id)
	}
	raw, err := fs.ReadFile(caseFiles, "cases/"+id+".json")
	if err != nil {
		return Sample{}, fmt.Errorf("eval: read sample %q: %w", id, err)
	}
	var wire struct {
		ID              string         `json:"id"`
		Name            string         `json:"name"`
		Kind            string         `json:"kind"`
		Target          string         `json:"target"`
		Project         ProjectDoc     `json:"project"`
		Facts           []Fact         `json:"facts"`
		Evidence        []Evidence     `json:"evidence"`
		Reviews         []SampleReview `json:"reviews"`
		Guide           Guide          `json:"guide"`
		ReferenceSHA256 string         `json:"reference_sha256"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return Sample{}, fmt.Errorf("eval: decode sample %q: %w", id, err)
	}
	s := Sample{
		ID:              wire.ID,
		Name:            wire.Name,
		Kind:            wire.Kind,
		Target:          wire.Target,
		Project:         wire.Project,
		Facts:           wire.Facts,
		Evidence:        wire.Evidence,
		Reviews:         wire.Reviews,
		Guide:           wire.Guide,
		ReferenceSHA256: wire.ReferenceSHA256,
	}
	if s.ID != id || s.Name == "" || (s.Kind != KindHTTP && s.Kind != KindNonHTTP) ||
		s.Target == "" || s.Project.Start == "" || s.Project.End == "" ||
		len(s.Project.Constraints) == 0 || len(s.Facts) == 0 || len(s.Evidence) == 0 ||
		len(s.Reviews) == 0 || len(s.Guide.MustPreserve) == 0 || len(s.Guide.MustNotClaim) == 0 ||
		len(s.Guide.EvidenceGaps) == 0 {
		return Sample{}, fmt.Errorf("eval: sample %q is incomplete", id)
	}
	for _, f := range s.Facts {
		if f.Severity == "" || f.SeverityNote == "" {
			return Sample{}, fmt.Errorf("eval: sample %q fact %q has no grade", id, f.ID)
		}
		if reason := profileReason(&f.Profile, s.Evidence); reason != "" {
			return Sample{}, fmt.Errorf("eval: sample %q fact %q profile %s", id, f.ID, reason)
		}
	}
	return s, nil
}

// profileReason checks the corpus profile shape: the core slots a ten-section
// report transcribes must carry content, every step names a title and a
// verbatim request, and every citation — and every evidence file of the
// sample — resolves, so a report's steps can cite the whole proof set.
func profileReason(p *VulnProfile, evidence []Evidence) string {
	if p.VulnType == "" || p.CWE == "" || p.Impact == "" ||
		len(p.Assets) == 0 || len(p.Harms) == 0 || len(p.Fixes) == 0 {
		return "is missing core slots"
	}
	if len(p.Steps) == 0 {
		return "has no reproduction steps"
	}
	files := map[string]bool{}
	for _, e := range evidence {
		files[e.File] = true
	}
	cited := map[string]bool{}
	for i, step := range p.Steps {
		if step.Title == "" || step.Request == "" {
			return fmt.Sprintf("step %d has no title or request", i+1)
		}
		for _, cite := range step.Evidence {
			if !files[cite] {
				return fmt.Sprintf("step %d cites %q outside the sample evidence", i+1, cite)
			}
			cited[cite] = true
		}
	}
	for _, e := range evidence {
		if !cited[e.File] {
			return fmt.Sprintf("evidence %q is cited by no step", e.File)
		}
	}
	return ""
}

// ModelMaterial returns the sample slice a model may see. Dropping the
// guide here is the isolation boundary: model-visible material must never
// carry the review criteria.
func (s Sample) ModelMaterial() ModelMaterial {
	return ModelMaterial{
		Project:  s.Project,
		Facts:    append([]Fact(nil), s.Facts...),
		Evidence: append([]Evidence(nil), s.Evidence...),
		Reviews:  append([]SampleReview(nil), s.Reviews...),
	}
}

// SampleDigest returns the stable digest of a sample's embedded corpus
// file. A comparison is only comparable when both runs evaluated the same
// corpus bytes, so the digest covers the whole file, reviewer material
// included.
func SampleDigest(id string) (string, error) {
	allowed := false
	for _, candidate := range allowedSamples {
		if id == candidate {
			allowed = true
			break
		}
	}
	if !allowed {
		return "", fmt.Errorf("eval: unknown sample id %q", id)
	}
	raw, err := fs.ReadFile(caseFiles, "cases/"+id+".json")
	if err != nil {
		return "", fmt.Errorf("eval: read sample %q: %w", id, err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// EvidenceForFile returns the verbatim content of one evidence file, or
// false when the sample has no such file.
func (s Sample) EvidenceForFile(file string) (string, bool) {
	for _, e := range s.Evidence {
		if e.File == file {
			return e.Content, true
		}
	}
	return "", false
}
