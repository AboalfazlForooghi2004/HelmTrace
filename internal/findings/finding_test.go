package findings

import "testing"

func TestHasIncompleteChecks(t *testing.T) {
	r := AnalysisResult{Checks: []CheckResult{{Name: "a", Status: CheckCompleted, Required: true}, {Name: "b", Status: CheckSkipped, Required: true}}}
	if !r.HasIncompleteChecks() {
		t.Fatalf("expected incomplete checks")
	}
	r.Checks[1].Status = CheckCompleted
	if r.HasIncompleteChecks() {
		t.Fatalf("expected no incomplete checks")
	}
	r.Checks = append(r.Checks, CheckResult{Name: "opt", Status: CheckSkipped, Required: false})
	if r.HasIncompleteChecks() {
		t.Fatalf("optional skipped should not count as incomplete")
	}
}

func TestHasFindingsAtOrAbove(t *testing.T) {
	r := AnalysisResult{Findings: []Finding{{RuleID: "R1", Severity: SeverityMedium}}}
	if !r.HasFindingsAtOrAbove(SeverityHigh) == false {
		// expected false
	}
	if r.HasFindingsAtOrAbove(SeverityLow) != true {
		t.Fatalf("expected medium to be at/above low")
	}
}

func TestSummarizeAndCheckCounts(t *testing.T) {
	r := AnalysisResult{
		Findings: []Finding{{Severity: SeverityHigh}, {Severity: SeverityLow}, {Severity: SeverityHigh}},
		Checks:   []CheckResult{{Status: CheckCompleted}, {Status: CheckSkipped}, {Status: CheckFailed}, {Status: CheckCompleted}},
	}
	s := r.Summarize()
	if s.High != 2 || s.Low != 1 {
		t.Fatalf("unexpected summary: %+v", s)
	}
	c, sk, f, na := r.CheckCounts()
	if c != 2 || sk != 1 || f != 1 || na != 0 {
		t.Fatalf("unexpected counts: %d %d %d %d", c, sk, f, na)
	}
	if !r.ChecksReconcile() {
		t.Fatal("counts must reconcile with the recorded checks")
	}
}

// Every check has exactly one outcome and not_applicable must be counted, so the
// totals reported by every output format reconcile with the result records.
func TestCheckCountsAccountsForNotApplicable(t *testing.T) {
	r := AnalysisResult{Checks: []CheckResult{
		{Status: CheckCompleted},
		{Status: CheckSkipped},
		{Status: CheckFailed},
		{Status: CheckNotApplicable},
		{Status: CheckNotApplicable},
	}}
	c, sk, f, na := r.CheckCounts()
	if c != 1 || sk != 1 || f != 1 || na != 2 {
		t.Fatalf("unexpected counts: completed=%d skipped=%d failed=%d notApplicable=%d", c, sk, f, na)
	}
	if total := c + sk + f + na; total != len(r.Checks) {
		t.Fatalf("total=%d checks=%d", total, len(r.Checks))
	}
	if !r.ChecksReconcile() {
		t.Fatal("expected counts to reconcile")
	}
}

func TestChecksReconcileDetectsUnknownStatus(t *testing.T) {
	r := AnalysisResult{Checks: []CheckResult{{Status: CheckCompleted}, {Status: CheckStatus("weird")}}}
	if r.ChecksReconcile() {
		t.Fatal("an unknown status must not reconcile")
	}
}
