package eval

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// All six samples must load with every field the neutral format promises:
// project document, facts, evidence, review records, reviewer guide and
// the reference digest.
func TestLoadAllSamplesComplete(t *testing.T) {
	ids := IDs()
	if len(ids) != 6 {
		t.Fatalf("IDs() returned %d samples, want 6", len(ids))
	}
	for i := 1; i < len(ids); i++ {
		if ids[i-1] >= ids[i] {
			t.Fatalf("IDs() not sorted: %v", ids)
		}
	}
	for _, id := range ids {
		s, err := Load(id)
		if err != nil {
			t.Fatalf("Load(%q): %v", id, err)
		}
		if s.ID != id {
			t.Fatalf("Load(%q) returned sample %q", id, s.ID)
		}
		if s.Name == "" || s.Target == "" || (s.Kind != KindHTTP && s.Kind != KindNonHTTP) {
			t.Fatalf("%s: name/kind/target incomplete", id)
		}
		if s.Project.Start == "" || s.Project.End == "" || len(s.Project.Constraints) == 0 {
			t.Fatalf("%s: project document incomplete", id)
		}
		if !strings.Contains(s.Project.Start, "离线合成") && !strings.Contains(s.Project.End, "离线合成") {
			t.Fatalf("%s: project document does not state offline synthesis", id)
		}
		if len(s.Facts) == 0 {
			t.Fatalf("%s: no facts", id)
		}
		for _, f := range s.Facts {
			if f.ID == "" || f.Type == "" || f.Title == "" || f.Conclusion == "" || len(f.Conditions) == 0 {
				t.Fatalf("%s: fact %q incomplete", id, f.ID)
			}
		}
		if len(s.Evidence) == 0 {
			t.Fatalf("%s: no evidence", id)
		}
		for _, e := range s.Evidence {
			if e.ID == "" || e.File == "" || e.Content == "" {
				t.Fatalf("%s: evidence %q incomplete", id, e.ID)
			}
		}
		if len(s.Reviews) == 0 {
			t.Fatalf("%s: no review records", id)
		}
		for _, r := range s.Reviews {
			if r.Fact == "" || r.Verdict == "" || r.Notes == "" {
				t.Fatalf("%s: review record for %q incomplete", id, r.Fact)
			}
		}
		if len(s.Guide.MustPreserve) == 0 || len(s.Guide.MustNotClaim) == 0 || len(s.Guide.EvidenceGaps) == 0 {
			t.Fatalf("%s: reviewer guide incomplete", id)
		}
		if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(s.ReferenceSHA256) {
			t.Fatalf("%s: reference digest %q is not a sha256 hex string", id, s.ReferenceSHA256)
		}
	}
	if _, err := Load("../idor"); err == nil {
		t.Fatal("Load accepted an id outside the fixed list")
	}
	if _, err := Load("unknown"); err == nil {
		t.Fatal("Load accepted an unknown id")
	}
}

// The model-visible slice must never carry reviewer-only material: the
// guide texts and the reference digest stay out of it by construction.
func TestModelMaterialExcludesReviewerGuide(t *testing.T) {
	for _, id := range IDs() {
		s, err := Load(id)
		if err != nil {
			t.Fatalf("Load(%q): %v", id, err)
		}
		encoded, err := json.Marshal(s.ModelMaterial())
		if err != nil {
			t.Fatalf("marshal model material of %s: %v", id, err)
		}
		material := string(encoded)
		// The evidence_gaps of the guide share their text with the review
		// notes by design of the source corpus, so their content cannot
		// prove a leak; the field names and the two guide groups that carry
		// unique text can.
		forbidden := append(append([]string{}, s.Guide.MustPreserve...), s.Guide.MustNotClaim...)
		forbidden = append(forbidden,
			"must_preserve", "must_not_claim", "evidence_gaps",
			"reference_sha256", s.ReferenceSHA256)
		for _, text := range forbidden {
			if strings.Contains(material, text) {
				t.Fatalf("%s: model material exposes reviewer content %q", id, text)
			}
		}
	}
}

// The sample digest pins the corpus bytes; it must be stable across calls
// and refuse unknown ids.
func TestSampleDigestStable(t *testing.T) {
	a, err := SampleDigest("idor")
	if err != nil {
		t.Fatalf("SampleDigest: %v", err)
	}
	b, err := SampleDigest("idor")
	if err != nil {
		t.Fatalf("SampleDigest: %v", err)
	}
	if a != b {
		t.Fatalf("SampleDigest not stable: %q vs %q", a, b)
	}
	if _, err := SampleDigest("unknown"); err == nil {
		t.Fatal("SampleDigest accepted an unknown id")
	}
}
