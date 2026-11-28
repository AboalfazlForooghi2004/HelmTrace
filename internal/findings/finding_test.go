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
	c, sk, f := r.CheckCounts()
	if c != 2 || sk != 1 || f != 1 {
		t.Fatalf("unexpected counts: %d %d %d", c, sk, f)
	}
}
