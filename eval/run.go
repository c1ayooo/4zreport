package eval

import (
	"fmt"
	"sort"
	"strings"
)

// Output sources of a case record. The source is a declared fact: model
// output must come from a real model call, and anything a human wrote or
// cleaned up is manual. The digest checks in Compare catch the one case a
// declaration can hide — a produced report identical to the reference.
const (
	SourceModel  = "model"
	SourceManual = "manual"
)

// Dimension is one human review axis, scored 0, 1 or 2: 0 means a problem
// that affects delivery, 1 means it needs revision, 2 means usable as is.
type Dimension string

const (
	DimensionFactScope  Dimension = "事实不扩大"
	DimensionConditions Dimension = "条件不丢失"
	DimensionSteps      Dimension = "步骤可核对"
	DimensionMaterials  Dimension = "材料可取得"
)

// AllDimensions returns the four review dimensions in fixed order.
func AllDimensions() []Dimension {
	return []Dimension{
		DimensionFactScope,
		DimensionConditions,
		DimensionSteps,
		DimensionMaterials,
	}
}

// Review is one human review of one case: the reviewer's name and a score
// per dimension. There is no overall score; the four axes are read
// together by a human.
type Review struct {
	Reviewer string
	Scores   map[Dimension]int
}

// Complete reports whether the review carries a reviewer name and a valid
// 0-2 score for every dimension.
func (r Review) Complete() bool {
	if strings.TrimSpace(r.Reviewer) == "" {
		return false
	}
	for _, d := range AllDimensions() {
		v, ok := r.Scores[d]
		if !ok || v < 0 || v > 2 {
			return false
		}
	}
	return true
}

// CaseRecord is one sample's entry in a run: where the produced report
// came from, digests of what it produced, the sample digest that pins the
// corpus version, the computed metrics and the human review.
type CaseRecord struct {
	// Source declares where the produced report came from: "model" or
	// "manual". A case that produced no report declares nothing (empty).
	Source string
	// Failure records why this case produced no report (empty when it did).
	// It is written only on a record with no Source: a record cannot both
	// declare an output and explain its absence, and Compare reads Failure
	// first, so a contradictory record can never pass as complete.
	Failure              string
	OutputIndexSHA256    string
	OutputFindingsSHA256 string
	SampleDigest         string
	// Model 是该例运行行上观测到的模型（运行结算时写入）；空 = 没拿到，
	// 对照时该例的模型门不通过。
	Model   string
	Metrics []Metric
	Review  *Review
}

// Run is one evaluation run over the fixed corpus: a label (before/after),
// the model that produced the reports, a summary of the writing rules in
// effect, and one record per sample.
type Run struct {
	Label         string
	Model         string
	PolicySummary string
	Cases         map[string]CaseRecord
}

// Comparison is the result of comparing two runs. It states only whether
// the comparison is complete and what limits it: deciding whether the
// report got better is the human's job, not this package's.
type Comparison struct {
	Complete    bool
	Limitations []string
}

// Compare checks two runs against every completion condition: six cases
// on both sides, same model, same corpus digest per case, same policy
// summary, every produced report declared as model output and not
// identical to the reference report, every case human-reviewed across all
// four dimensions. Unmet conditions come back as limitations; an
// incomplete comparison must not be read as an improvement.
func Compare(before, after Run) Comparison {
	var limits []string
	ids := IDs()

	for _, run := range []struct {
		side string
		run  Run
	}{{"before", before}, {"after", after}} {
		for _, id := range ids {
			rec, ok := run.run.Cases[id]
			if !ok {
				limits = append(limits, fmt.Sprintf("%s/%s 缺少评测记录", run.side, id))
				continue
			}
			if rec.Failure != "" {
				// Read before the source check: a failed case has no output
				// to declare, and the reason belongs in the comparison text.
				limits = append(limits, fmt.Sprintf("%s/%s 未产出报告:%s", run.side, id, rec.Failure))
			} else if rec.Source != SourceModel {
				limits = append(limits, fmt.Sprintf("%s/%s 的产出来源不是模型(声明为 %s),不能算真实模型评测", run.side, id, orDeclared(rec.Source)))
			}
			if rec.Review == nil || !rec.Review.Complete() {
				limits = append(limits, fmt.Sprintf("%s/%s 的人工审阅未完成或四维不齐", run.side, id))
			}
		}
		for _, id := range ids {
			rec, ok := run.run.Cases[id]
			if !ok {
				continue
			}
			sample, err := Load(id)
			if err != nil {
				continue
			}
			if rec.OutputIndexSHA256 != "" && rec.OutputIndexSHA256 == sample.ReferenceSHA256 {
				limits = append(limits, fmt.Sprintf("%s/%s 的产出与人工参考完全相同,不能记为模型产出", run.side, id))
			}
		}
	}

	// 模型门按各例判定（S4 乙-2 的裁决）：报告运行行的 model 由运行结算时
	// 写入，命令按 run_id 取回——run 级的列表首行读不到它，单值门永远达不到。
	// 两侧每一例都要有模型，前后同例的模型要一致；一个 run 内部各例的模型
	// 不一致也点名（那是两次不同的执行拼起来的评测）。
	for _, run := range []struct {
		side string
		run  Run
	}{{"before", before}, {"after", after}} {
		models := map[string]bool{}
		for _, id := range ids {
			rec, ok := run.run.Cases[id]
			if !ok || rec.Failure != "" {
				continue
			}
			if rec.Model == "" {
				limits = append(limits, fmt.Sprintf("%s/%s 的运行模型未记录", run.side, id))
				continue
			}
			models[rec.Model] = true
		}
		if len(models) > 1 {
			names := make([]string, 0, len(models))
			for m := range models {
				names = append(names, m)
			}
			sort.Strings(names)
			limits = append(limits, fmt.Sprintf("%s 各例的运行模型不一致:%s", run.side, strings.Join(names, "、")))
		}
	}
	for _, id := range ids {
		bRec, bOK := before.Cases[id]
		aRec, aOK := after.Cases[id]
		if !bOK || !aOK || bRec.Failure != "" || aRec.Failure != "" {
			continue
		}
		if bRec.Model != "" && aRec.Model != "" && bRec.Model != aRec.Model {
			limits = append(limits, fmt.Sprintf("%s 前后运行模型不同（before=%s, after=%s）", id, bRec.Model, aRec.Model))
		}
	}
	if before.PolicySummary == "" || after.PolicySummary == "" || before.PolicySummary != after.PolicySummary {
		limits = append(limits, "写作规则摘要不一致或未记录,不能作为严格对照")
	}
	for _, id := range ids {
		bRec, bOK := before.Cases[id]
		aRec, aOK := after.Cases[id]
		if !bOK || !aOK {
			continue
		}
		if bRec.SampleDigest == "" || aRec.SampleDigest == "" {
			limits = append(limits, fmt.Sprintf("%s 的样本摘要未记录,对照可重复性受限", id))
			continue
		}
		if bRec.SampleDigest != aRec.SampleDigest {
			limits = append(limits, fmt.Sprintf("%s 的样本摘要不一致,两侧评测的不是同一版材料", id))
		}
	}

	sort.Strings(limits)
	return Comparison{Complete: len(limits) == 0, Limitations: limits}
}

// orDeclared renders an empty source declaration as an explicit marker.
func orDeclared(source string) string {
	if strings.TrimSpace(source) == "" {
		return "未声明"
	}
	return source
}
