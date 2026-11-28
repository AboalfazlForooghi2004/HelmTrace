package analyzer

import (
	"context"
	"testing"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

func TestDriftAnalyzer_TwoReleasesSameNamespaceIsolationByInventory(t *testing.T) {
	// Drift analyzer compares provided inventories; ownership isolation must be enforced before calling.
	rendered := &manifest.Inventory{Resources: []manifest.Resource{{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns", Name: "app-a", Raw: map[string]any{}}}}
	live := &manifest.Inventory{Resources: []manifest.Resource{{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns", Name: "app-b", Raw: map[string]any{"metadata": map[string]any{"labels": map[string]any{"app.kubernetes.io/instance": "app-b"}}}}}}
	fs, _, err := NewDriftAnalyzer().Analyze(context.Background(), Input{RenderedInventory: rendered, LiveInventory: live, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-deployments", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	// app-b is live-only relative to app-a rendered; drift analyzer may report HT-DRIFT-002 as inferred. This is expected at analyzer layer; ownership filtering must happen at collector layer.
	found := false
	for _, f := range fs {
		if f.RuleID == "HT-DRIFT-002" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected inferred live-only finding at analyzer layer, got %+v", fs)
	}
}
