package findings

import "testing"

func TestDeduplicate(t *testing.T) {
	in := []Finding{
		{RuleID: "R1", Severity: SeverityMedium, VerificationMethod: VerificationStatic, Resource: ResourceRef{Kind: "Deployment", Name: "a"}, Evidence: "e"},
		{RuleID: "R1", Severity: SeverityHigh, VerificationMethod: VerificationStatic, Resource: ResourceRef{Kind: "Deployment", Name: "a"}, Evidence: "e"},
		{RuleID: "R2", Severity: SeverityLow, VerificationMethod: VerificationStatic, Resource: ResourceRef{Kind: "Deployment", Name: "a"}, Evidence: "e2"},
	}
	out := Deduplicate(in)
	if len(out) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(out))
	}
	if out[0].RuleID != "R1" || out[0].Severity != SeverityHigh {
		t.Fatalf("expected highest severity duplicate kept first, got %+v", out[0])
	}
}
