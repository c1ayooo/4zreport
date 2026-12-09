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

// Fact is one reportable fact of a sample.
type Fact struct {
	ID         string   `json:"id"`
	Type       string   `json:"type"`
	Title      string   `json:"title"`
	Conclusion string   `json:"conclusion"`
	Conditions []string `json:"conditions"`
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
	return s, nil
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
