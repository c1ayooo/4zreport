package retest

import (
	"errors"
	"strings"
	"testing"
	"time"
)

var startedAt = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

func inProgress(id string) Retest {
	retest, err := Start(id, "fact-1", "assertion-v3", "run-7", nil, startedAt)
	if err != nil {
		panic(err)
	}
	return retest
}

// TestStartCreatesInProgressRetest guards the value-object shape: a fresh
// retest is in progress, carries the caller-supplied IDs, assertion version,
// run ID and start time, and has no finish time or note yet.
func TestStartCreatesInProgressRetest(t *testing.T) {
	retest, err := Start("r-1", "fact-1", "assertion-v3", "run-7", nil, startedAt)
	if err != nil {
		t.Fatal(err)
	}
	if retest.ID != "r-1" || retest.FactID != "fact-1" || retest.AssertionVersion != "assertion-v3" ||
		retest.RunID != "run-7" || retest.Status != StatusInProgress || !retest.StartedAt.Equal(startedAt) {
		t.Fatalf("retest is wrong: %+v", retest)
	}
	if !retest.FinishedAt.IsZero() || retest.Note != "" || retest.AssertionChanged {
		t.Fatalf("fresh retest carries conclusion state: %+v", retest)
	}
}

// TestStartRequiresIDFactAndAssertionVersion guards input validation: an
// empty retest ID, fact ID or assertion version is rejected instead of being
// stored as a silent zero value.
func TestStartRequiresIDFactAndAssertionVersion(t *testing.T) {
	cases := []struct {
		name             string
		id, fact, assert string
	}{
		{"missing retest ID", "", "fact-1", "v1"},
		{"missing fact ID", "r-1", "", "v1"},
		{"missing assertion version", "r-1", "fact-1", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Start(tc.id, tc.fact, tc.assert, "", nil, startedAt); err == nil {
				t.Fatal("start accepted an empty required field")
			}
		})
	}
}

// TestStartRejectsFactWithInProgressRetest guards the dedup rule: the same
// fact may hold only one in-progress retest; a duplicate start returns an
// explicit error carrying the running retest's ID.
func TestStartRejectsFactWithInProgressRetest(t *testing.T) {
	running := inProgress("r-1")
	_, err := Start("r-2", "fact-1", "assertion-v3", "run-8", []Retest{running}, startedAt)
	if !errors.Is(err, ErrAlreadyInProgress) {
		t.Fatalf("duplicate start err=%v want ErrAlreadyInProgress", err)
	}
	// The running retest's ID must be named so the operator sees the blocker.
	if !strings.Contains(err.Error(), "r-1") {
		t.Fatalf("error does not name the running retest: %v", err)
	}
}

// TestStartIgnoresOtherFactsHistory guards the dedup scope: an in-progress
// retest for a different fact does not block this fact.
func TestStartIgnoresOtherFactsHistory(t *testing.T) {
	other := inProgress("r-other")
	other.FactID = "fact-2"
	if _, err := Start("r-1", "fact-1", "assertion-v3", "", []Retest{other}, startedAt); err != nil {
		t.Fatalf("start blocked by another fact's retest: %v", err)
	}
}

// TestStartAllowsNewRetestAfterConcludedHistory guards the restart rule:
// once every historical retest has a conclusion, starting a new one is
// allowed — history is the caller's concern, not a blocker.
func TestStartAllowsNewRetestAfterConcludedHistory(t *testing.T) {
	for _, verdict := range []Status{StatusReproduced, StatusFixed, StatusInconclusive} {
		concluded, err := inProgress("r-old").Conclude(verdict, "assertion-v3", "done", startedAt.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Start("r-new", "fact-1", "assertion-v4", "", []Retest{concluded}, startedAt); err != nil {
			t.Fatalf("restart after verdict %s blocked: %v", verdict, err)
		}
	}
}

// TestConcludeRecordsVerdictBoundToStartAssertionVersion guards the core
// rule: the conclusion transitions the retest to the given verdict, stamps
// the finish time and note, and stays bound to the assertion version from
// start even when the caller observed the same version again.
func TestConcludeRecordsVerdictBoundToStartAssertionVersion(t *testing.T) {
	retest := inProgress("r-1")
	finishedAt := startedAt.Add(2 * time.Hour)
	concluded, err := retest.Conclude(StatusFixed, "assertion-v3", "对照正常，原触发失效", finishedAt)
	if err != nil {
		t.Fatal(err)
	}
	if concluded.Status != StatusFixed || concluded.Note != "对照正常，原触发失效" ||
		!concluded.FinishedAt.Equal(finishedAt) {
		t.Fatalf("conclusion fields are wrong: %+v", concluded)
	}
	if concluded.AssertionVersion != "assertion-v3" || concluded.AssertionChanged {
		t.Fatalf("conclusion drifted from the start assertion version: %+v", concluded)
	}
}

// TestConcludeFlagsAssertionChangedButKeepsStartVersion guards the binding
// rule under change: when the assertion changed during the retest, the
// conclusion is still recorded against the start version and the result
// carries the「断言已变」flag.
func TestConcludeFlagsAssertionChangedButKeepsStartVersion(t *testing.T) {
	concluded, err := inProgress("r-1").Conclude(StatusReproduced, "assertion-v9", "断言已更新后复测", startedAt.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if concluded.AssertionVersion != "assertion-v3" {
		t.Fatalf("conclusion moved to the new version: %+v", concluded)
	}
	if !concluded.AssertionChanged {
		t.Fatalf("assertion change was not flagged: %+v", concluded)
	}
}

// TestConcludeLeavesOriginalValueUnchanged guards value semantics: the
// concluded result is a new value; the original stays in progress so the
// caller can keep both as ledger history.
func TestConcludeLeavesOriginalValueUnchanged(t *testing.T) {
	retest := inProgress("r-1")
	concluded, err := retest.Conclude(StatusFixed, "assertion-v3", "ok", startedAt.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if retest.Status != StatusInProgress || !retest.FinishedAt.IsZero() || retest.Note != "" {
		t.Fatalf("original value was mutated: %+v", retest)
	}
	if concluded.Status != StatusFixed {
		t.Fatalf("returned value has no conclusion: %+v", concluded)
	}
}

// TestConcludeRejectsConcludedRetest guards the single-conclusion rule:
// only an in-progress retest can be concluded; concluding any terminal
// state again returns ErrNotInProgress.
func TestConcludeRejectsConcludedRetest(t *testing.T) {
	for _, verdict := range []Status{StatusReproduced, StatusFixed, StatusInconclusive} {
		concluded, err := inProgress("r-1").Conclude(verdict, "assertion-v3", "done", startedAt.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := concluded.Conclude(StatusFixed, "assertion-v3", "again", startedAt.Add(2*time.Hour)); !errors.Is(err, ErrNotInProgress) {
			t.Fatalf("concluding verdict %s twice err=%v want ErrNotInProgress", verdict, err)
		}
	}
}

// TestConcludeRejectsInvalidVerdict guards the closed enum: the only legal
// conclusions are the three verdict states; "in progress" or an undefined
// value is not a conclusion.
func TestConcludeRejectsInvalidVerdict(t *testing.T) {
	for _, bad := range []Status{StatusInProgress, Status(99)} {
		if _, err := inProgress("r-1").Conclude(bad, "assertion-v3", "", startedAt.Add(time.Hour)); !errors.Is(err, ErrInvalidStatus) {
			t.Fatalf("conclude with %s err=%v want ErrInvalidStatus", bad, err)
		}
	}
}

// TestConcludeRequiresObservedAssertionVersion guards the binding input: the
// caller must state which assertion version it observed; an empty
// observation is rejected instead of silently treated as unchanged.
func TestConcludeRequiresObservedAssertionVersion(t *testing.T) {
	if _, err := inProgress("r-1").Conclude(StatusFixed, "", "", startedAt.Add(time.Hour)); err == nil {
		t.Fatal("conclude accepted an empty observed assertion version")
	}
}

// TestConcludeRejectsTimeBeforeStart guards the time contract: a conclusion
// stamped before the retest started is rejected instead of entering the
// ledger with an impossible interval.
func TestConcludeRejectsTimeBeforeStart(t *testing.T) {
	if _, err := inProgress("r-1").Conclude(StatusFixed, "assertion-v3", "", startedAt.Add(-time.Second)); err == nil {
		t.Fatal("conclude accepted a time before start")
	}
	if _, err := inProgress("r-1").Conclude(StatusFixed, "assertion-v3", "", startedAt); err != nil {
		t.Fatalf("conclude at exactly the start time rejected: %v", err)
	}
}

// TestStatusNamesRoundTrip guards the closed enum's external names: every
// status stringifies to its reference-compatible token, parses back, and an
// unknown name is an error rather than a zero value.
func TestStatusNamesRoundTrip(t *testing.T) {
	for _, status := range []Status{StatusInProgress, StatusReproduced, StatusFixed, StatusInconclusive} {
		parsed, err := ParseStatus(status.String())
		if err != nil || parsed != status {
			t.Fatalf("round trip failed for %s: %s %v", status, parsed, err)
		}
	}
	if _, err := ParseStatus("stopped"); err == nil {
		t.Fatal("unknown status name parsed without error")
	}
	if _, err := ParseStatus(""); err == nil {
		t.Fatal("empty status name parsed without error")
	}
	want := map[Status]string{
		StatusInProgress:   "in_progress",
		StatusReproduced:   "reproduced",
		StatusFixed:        "fixed",
		StatusInconclusive: "inconclusive",
	}
	for status, name := range want {
		if status.String() != name {
			t.Fatalf("status %d name=%q want %q", status, status.String(), name)
		}
	}
}
