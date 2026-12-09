package eval

import (
	"strings"
	"testing"
)

func fullScores() map[Dimension]int {
	scores := map[Dimension]int{}
	for _, d := range AllDimensions() {
		scores[d] = 2
	}
	return scores
}

// completeRun builds a run that satisfies every comparison condition.
func completeRun(label string) Run {
	run := Run{
		Label:         label,
		Model:         "test-model/1",
		PolicySummary: "整项目体例,每条漏洞 40 行,四项必含",
		Cases:         map[string]CaseRecord{},
	}
	for _, id := range IDs() {
		digest, err := SampleDigest(id)
		if err != nil {
			continue
		}
		run.Cases[id] = CaseRecord{
			Source:               SourceModel,
			Model:                "test-model/1",
			OutputIndexSHA256:    "index-" + id,
			OutputFindingsSHA256: "findings-" + id,
			SampleDigest:         digest,
			Review:               &Review{Reviewer: "操作员", Scores: fullScores()},
		}
	}
	return run
}

func mutate(run Run, id string, fn func(*CaseRecord)) Run {
	rec := run.Cases[id]
	fn(&rec)
	run.Cases[id] = rec
	return run
}

func limitMentions(t *testing.T, c Comparison, want string) {
	t.Helper()
	for _, l := range c.Limitations {
		if strings.Contains(l, want) {
			return
		}
	}
	t.Fatalf("limitations %v do not mention %q", c.Limitations, want)
}

// Two complete runs compare clean: every completion condition is met.
func TestCompareComplete(t *testing.T) {
	c := Compare(completeRun("before"), completeRun("after"))
	if !c.Complete {
		t.Fatalf("comparison should be complete, limitations: %v", c.Limitations)
	}
	if len(c.Limitations) != 0 {
		t.Fatalf("complete comparison should list no limitations: %v", c.Limitations)
	}
}

// Every side must carry all six samples.
func TestCompareRequiresAllSamples(t *testing.T) {
	before := completeRun("before")
	after := completeRun("after")
	delete(after.Cases, "session")
	c := Compare(before, after)
	if c.Complete {
		t.Fatal("comparison should be incomplete")
	}
	limitMentions(t, c, "after/session 缺少评测记录")
}

// 模型门按各例判定（eval-S2b）：前后同例的模型都非空且相同才算过。
// 防的失败：run 级单值门读不到任何东西（报告运行行的 model 由结算时写入，
// 列表首行恒空），一致性门永远达不到；改按例后，缺模型与前后不同都点名
// 到具体那一例。
func TestCompareRequiresSameModelPerCase(t *testing.T) {
	before := completeRun("before")
	after := mutate(completeRun("after"), "injection", func(rec *CaseRecord) { rec.Model = "other-model/2" })
	c := Compare(before, after)
	if c.Complete {
		t.Fatal("comparison should be incomplete")
	}
	limitMentions(t, c, "injection 前后运行模型不同")
	// 其余各例模型一致，不再有 run 级的模型 limitation。
	for _, l := range c.Limitations {
		if strings.Contains(l, "模型标识不一致") {
			t.Fatalf("run-level model gate resurfaced: %v", c.Limitations)
		}
	}

	// 缺模型：有产出的记录不带模型，点名那一例。
	after2 := mutate(completeRun("after"), "idor", func(rec *CaseRecord) { rec.Model = "" })
	c = Compare(before, after2)
	if c.Complete {
		t.Fatal("comparison should be incomplete")
	}
	limitMentions(t, c, "idor 的运行模型未记录")

	// 两侧都有产出但一侧整批缺模型：逐例点名。
	after3 := mutate(completeRun("after"), "injection", func(rec *CaseRecord) { rec.Model = "" })
	after3.Cases["idor"] = func() CaseRecord { r := after3.Cases["idor"]; r.Model = ""; return r }()
	c = Compare(completeRun("before"), after3)
	if c.Complete {
		t.Fatal("comparison should be incomplete")
	}
	limitMentions(t, c, "after/idor 的运行模型未记录")
	limitMentions(t, c, "after/injection 的运行模型未记录")

	// 同一 run 内各例的模型不一致：点名该 run 与两个模型。
	mixed := completeRun("mixed")
	if rec := mixed.Cases["injection"]; true {
		rec.Model = "other-model/2"
		mixed.Cases["injection"] = rec
	}
	c = Compare(mixed, completeRun("after"))
	if c.Complete {
		t.Fatal("comparison should be incomplete")
	}
	limitMentions(t, c, "before 各例的运行模型不一致")
}

// The per-case sample digest pins the corpus version; a mismatch means the
// two sides did not evaluate the same material.
func TestCompareRequiresSameSampleDigest(t *testing.T) {
	before := completeRun("before")
	after := mutate(completeRun("after"), "injection", func(rec *CaseRecord) {
		rec.SampleDigest = "deadbeef"
	})
	c := Compare(before, after)
	if c.Complete {
		t.Fatal("comparison should be incomplete")
	}
	limitMentions(t, c, "injection 的样本摘要不一致")
}

// The policy summary must be present and equal on both sides.
func TestCompareRequiresSamePolicySummary(t *testing.T) {
	before := completeRun("before")
	after := completeRun("after")
	after.PolicySummary = "单漏洞体例,60 行"
	c := Compare(before, after)
	if c.Complete {
		t.Fatal("comparison should be incomplete")
	}
	limitMentions(t, c, "写作规则摘要不一致")
}

// Every produced report must be declared as model output.
func TestCompareRequiresModelSource(t *testing.T) {
	before := completeRun("before")
	after := mutate(completeRun("after"), "idor", func(rec *CaseRecord) {
		rec.Source = SourceManual
	})
	c := Compare(before, after)
	if c.Complete {
		t.Fatal("comparison should be incomplete")
	}
	limitMentions(t, c, "产出来源不是模型")
}

// A case that produced no report must keep the comparison incomplete and
// carry its reason into the limitations. Before Failure existed the caller
// pre-declared Source=model for every case, so a failed generation came out
// as "0 failed" and a comparison with empty digests could read as complete.
// A contradictory record (a failure reason plus a declared source) is read
// as failed too: it can never pass.
func TestCompareNamesFailedCase(t *testing.T) {
	before := completeRun("before")
	after := mutate(completeRun("after"), "idor", func(rec *CaseRecord) {
		*rec = CaseRecord{SampleDigest: rec.SampleDigest, Failure: "报告生成未完成:超时"}
	})
	c := Compare(before, after)
	if c.Complete {
		t.Fatal("a failed case must keep the comparison incomplete")
	}
	limitMentions(t, c, "未产出报告")
	limitMentions(t, c, "超时")

	contradiction := mutate(completeRun("after"), "idor", func(rec *CaseRecord) {
		rec.Failure = "报告生成未完成:超时"
	})
	if c := Compare(before, contradiction); c.Complete {
		t.Fatal("a record that both declares a source and a failure must not pass")
	}
}

// A produced report identical to the reference report cannot count as
// model output, whatever its declared source.
func TestCompareRejectsReferenceCopy(t *testing.T) {
	sample := loadSample(t, "non-http")
	before := completeRun("before")
	after := mutate(completeRun("after"), "non-http", func(rec *CaseRecord) {
		rec.OutputIndexSHA256 = sample.ReferenceSHA256
	})
	c := Compare(before, after)
	if c.Complete {
		t.Fatal("comparison should be incomplete")
	}
	limitMentions(t, c, "产出与人工参考完全相同")
}

// Every case must carry a review with all four dimensions scored 0-2 and a
// reviewer name.
func TestCompareRequiresCompleteReview(t *testing.T) {
	before := completeRun("before")
	after := mutate(completeRun("after"), "concurrency", func(rec *CaseRecord) {
		scores := fullScores()
		delete(scores, DimensionMaterials)
		rec.Review = &Review{Reviewer: "操作员", Scores: scores}
	})
	c := Compare(before, after)
	if c.Complete {
		t.Fatal("comparison should be incomplete")
	}
	limitMentions(t, c, "人工审阅未完成")
	// A missing review and an unreviewed run fail the same way.
	after = mutate(completeRun("after"), "concurrency", func(rec *CaseRecord) {
		rec.Review = nil
	})
	c = Compare(before, after)
	if c.Complete {
		t.Fatal("comparison should be incomplete without a review")
	}
	// An out-of-range score is not a review.
	after = mutate(completeRun("after"), "concurrency", func(rec *CaseRecord) {
		rec.Review = &Review{Reviewer: "操作员", Scores: map[Dimension]int{
			DimensionFactScope: 2, DimensionConditions: 2, DimensionSteps: 2, DimensionMaterials: 3,
		}}
	})
	c = Compare(before, after)
	if c.Complete {
		t.Fatal("comparison should be incomplete for an out-of-range score")
	}
}

// Review.Complete is the per-case gate the comparison relies on.
func TestReviewComplete(t *testing.T) {
	ok := Review{Reviewer: "操作员", Scores: fullScores()}
	if !ok.Complete() {
		t.Fatal("complete review reported incomplete")
	}
	noName := Review{Scores: fullScores()}
	if noName.Complete() {
		t.Fatal("review without reviewer name reported complete")
	}
	partial := Review{Reviewer: "操作员", Scores: map[Dimension]int{DimensionFactScope: 2}}
	if partial.Complete() {
		t.Fatal("review with one dimension reported complete")
	}
}
