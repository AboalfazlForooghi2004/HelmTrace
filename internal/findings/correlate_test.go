package findings

import "testing"

func TestAssignIDsStableAndUnique(t *testing.T) {
	in := []Finding{
		{RuleID: "HT-SEC-001", Resource: ResourceRef{Kind: "Deployment", Namespace: "ns", Name: "web", Container: "app"}, VerificationMethod: VerificationStatic},
		{RuleID: "HT-SEC-001", Resource: ResourceRef{Kind: "Deployment", Namespace: "ns", Name: "web", Container: "sidecar"}, VerificationMethod: VerificationStatic},
	}
	out := AssignIDs(in)
	if out[0].ID == out[1].ID {
		t.Fatalf("expected unique IDs, got %q", out[0].ID)
	}
	again := AssignIDs(in)
	if out[0].ID != again[0].ID || out[1].ID != again[1].ID {
		t.Fatalf("IDs are not stable: %q/%q vs %q/%q", out[0].ID, out[1].ID, again[0].ID, again[1].ID)
	}
}

func TestCorrelateRelatedPrivilegeFindings(t *testing.T) {
	ref := ResourceRef{Kind: "Deployment", Namespace: "ns", Name: "web", Container: "app"}
	in := []Finding{
		{RuleID: "HT-SEC-001", Resource: ref, VerificationMethod: VerificationStatic},
		{RuleID: "HT-SEC-004", Resource: ref, VerificationMethod: VerificationStatic},
		{RuleID: "HT-SEC-001", Resource: ResourceRef{Kind: "Deployment", Namespace: "ns", Name: "other", Container: "app"}, VerificationMethod: VerificationStatic},
	}
	out := Correlate(in)
	if len(out[0].RelatedFindings) != 1 || out[0].RelatedFindings[0] != out[1].ID {
		t.Fatalf("expected HT-SEC-001 to relate to HT-SEC-004, got %+v", out[0].RelatedFindings)
	}
	if len(out[2].RelatedFindings) != 0 {
		t.Fatalf("different resources must not correlate: %+v", out[2].RelatedFindings)
	}
}

func TestCorrelateDoesNotLinkDifferentContainers(t *testing.T) {
	in := []Finding{
		{RuleID: "HT-SEC-001", Resource: ResourceRef{Kind: "Deployment", Namespace: "ns", Name: "web", Container: "app"}, VerificationMethod: VerificationStatic},
		{RuleID: "HT-SEC-004", Resource: ResourceRef{Kind: "Deployment", Namespace: "ns", Name: "web", Container: "sidecar"}, VerificationMethod: VerificationStatic},
	}
	out := Correlate(in)
	if len(out[0].RelatedFindings) != 0 {
		t.Fatalf("different containers must not correlate: %+v", out[0].RelatedFindings)
	}
}
