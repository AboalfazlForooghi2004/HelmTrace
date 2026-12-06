package analyzer

import (
	"context"
	"testing"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
)

func TestNetworkPolicyAnalyzer_AllowAllIngressNotReportedAsIsolatedGapOnly(t *testing.T) {
	np := networkPolicy("np", "ns", map[string]any{}, []string{"Ingress"}, []any{map[string]any{}}, nil)
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	for _, f := range fs {
		if f.RuleID == "HT-NETPOL-001" {
			t.Fatalf("policy selects workload: %+v", fs)
		}
	}
	// allow-all ingress means not isolated; HT-NETPOL-003 for egress expected, ingress should not be claimed isolated.
	f := findRule(fs, "HT-NETPOL-003")
	if f == nil {
		t.Fatalf("expected HT-NETPOL-003, got %+v", fs)
	}
}
