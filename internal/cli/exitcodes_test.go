package cli

import (
	"testing"

	"github.com/helmtrace/helmtrace/internal/findings"
)

func TestExitCodeForResult(t *testing.T) {
	base := findings.AnalysisResult{Checks: []findings.CheckResult{{Name: "c", Status: findings.CheckCompleted, Required: true}}}
	if got := ExitCodeForResult(base, findings.SeverityHigh); got != ExitSuccess {
		t.Fatalf("expected success, got %d", got)
	}

	withFinding := base
	withFinding.Findings = []findings.Finding{{Severity: findings.SeverityHigh}}
	if got := ExitCodeForResult(withFinding, findings.SeverityHigh); got != ExitFindings {
		t.Fatalf("expected findings exit, got %d", got)
	}

	incomplete := base
	incomplete.Checks = append(incomplete.Checks, findings.CheckResult{Name: "k", Status: findings.CheckSkipped, Required: true, Reason: "no cluster"})
	if got := ExitCodeForResult(incomplete, findings.SeverityHigh); got != ExitChecksIncomplete {
		t.Fatalf("expected incomplete exit, got %d", got)
	}

	incompleteWithFinding := incomplete
	incompleteWithFinding.Findings = []findings.Finding{{Severity: findings.SeverityCritical}}
	if got := ExitCodeForResult(incompleteWithFinding, findings.SeverityHigh); got != ExitChecksIncomplete {
		t.Fatalf("incomplete should take precedence, got %d", got)
	}

	optionalSkipped := findings.AnalysisResult{Checks: []findings.CheckResult{{Name: "c", Status: findings.CheckCompleted, Required: true}, {Name: "trivy", Status: findings.CheckSkipped, Required: false, Reason: "disabled"}}}
	if got := ExitCodeForResult(optionalSkipped, findings.SeverityHigh); got != ExitSuccess {
		t.Fatalf("optional skipped should not make scan incomplete, got %d", got)
	}

	failedOptional := findings.AnalysisResult{Checks: []findings.CheckResult{{Name: "c", Status: findings.CheckCompleted, Required: true}, {Name: "trivy", Status: findings.CheckFailed, Required: false, Reason: "error"}}}
	if got := ExitCodeForResult(failedOptional, findings.SeverityHigh); got != ExitChecksIncomplete {
		t.Fatalf("failed selected check should not be clean, got %d", got)
	}
}

// A dataplane property that the Kubernetes API cannot observe is an optional
// capability limitation, not a required check failure.
func TestExitCodeForResultDataplaneLimitationIsNotIncomplete(t *testing.T) {
	result := findings.AnalysisResult{Checks: []findings.CheckResult{
		{Name: "live-networkpolicy-analysis", Status: findings.CheckCompleted, Required: true},
		{Name: "live-networkpolicy-enforcement", Status: findings.CheckSkipped, Required: false, Reason: "dataplane not observable through the Kubernetes API"},
		{Name: "runtime-evidence", Status: findings.CheckSkipped, Required: false, Reason: "not requested"},
	}}
	if got := ExitCodeForResult(result, findings.SeverityHigh); got != ExitSuccess {
		t.Fatalf("optional limitations must not make live analysis incomplete, got %d", got)
	}
	if result.HasIncompleteChecks() {
		t.Fatal("optional limitations must not be reported as incomplete checks")
	}
}

// A required check skipped because its required API access was unavailable still
// produces the incomplete result.
func TestExitCodeForResultRequiredAPISkipIsIncomplete(t *testing.T) {
	result := findings.AnalysisResult{Checks: []findings.CheckResult{
		{Name: "kubernetes-client", Status: findings.CheckSkipped, Required: true, Reason: "kubernetes client unavailable"},
		{Name: "live-networkpolicy-enforcement", Status: findings.CheckSkipped, Required: false},
	}}
	if got := ExitCodeForResult(result, findings.SeverityHigh); got != ExitChecksIncomplete {
		t.Fatalf("missing required API access must be incomplete, got %d", got)
	}
}

func TestParseFailOn(t *testing.T) {
	cases := map[string]findings.Severity{
		"critical": findings.SeverityCritical,
		"high":     findings.SeverityHigh,
		"medium":   findings.SeverityMedium,
		"":         findings.SeverityMedium,
		"low":      findings.SeverityLow,
		"info":     findings.SeverityInfo,
		"none":     "",
	}
	for in, want := range cases {
		got, err := ParseFailOn(in)
		if err != nil || got != want {
			t.Fatalf("ParseFailOn(%q)=%q,%v want %q", in, got, err, want)
		}
	}
	if _, err := ParseFailOn("bogus"); err == nil {
		t.Fatal("expected error for invalid fail-on")
	}
}

func TestExitCodeForResultFailOnNone(t *testing.T) {
	result := findings.AnalysisResult{
		Checks:   []findings.CheckResult{{Name: "c", Status: findings.CheckCompleted, Required: true}},
		Findings: []findings.Finding{{Severity: findings.SeverityCritical}},
	}
	if got := ExitCodeForResult(result, ""); got != ExitSuccess {
		t.Fatalf("fail-on none should ignore findings, got %d", got)
	}
}
