package cli

import (
	"testing"

	"github.com/helmtrace/helmtrace/internal/findings"
)

func TestExitCodeForResult(t *testing.T) {
	base := findings.AnalysisResult{Checks: []findings.CheckResult{{Name: "c", Status: findings.CheckCompleted}}}
	if got := ExitCodeForResult(base, findings.SeverityHigh); got != ExitSuccess {
		t.Fatalf("expected success, got %d", got)
	}

	withFinding := base
	withFinding.Findings = []findings.Finding{{Severity: findings.SeverityHigh}}
	if got := ExitCodeForResult(withFinding, findings.SeverityHigh); got != ExitFindings {
		t.Fatalf("expected findings exit, got %d", got)
	}

	incomplete := base
	incomplete.Checks = append(incomplete.Checks, findings.CheckResult{Name: "k", Status: findings.CheckSkipped, Reason: "no cluster"})
	if got := ExitCodeForResult(incomplete, findings.SeverityHigh); got != ExitChecksIncomplete {
		t.Fatalf("expected incomplete exit, got %d", got)
	}

	incompleteWithFinding := incomplete
	incompleteWithFinding.Findings = []findings.Finding{{Severity: findings.SeverityCritical}}
	if got := ExitCodeForResult(incompleteWithFinding, findings.SeverityHigh); got != ExitChecksIncomplete {
		t.Fatalf("incomplete should take precedence, got %d", got)
	}
}
