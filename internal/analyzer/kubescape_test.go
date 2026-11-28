package analyzer

import (
	"context"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

func kubescapeInsecureDeployment() manifest.Resource {
	return deployWithPodSpec("dep", "ns", map[string]any{
		"automountServiceAccountToken": true,
		"containers": []any{map[string]any{
			"name":    "app",
			"image":   "nginx:1.25",
			"command": []any{"sudo", "/bin/sh"},
			"ports": []any{map[string]any{
				"containerPort": 80,
				"hostPort":      8080,
			}},
			"securityContext": map[string]any{"readOnlyRootFilesystem": false},
		}},
	})
}

func TestKubescapeControlAnalyzerReportsCatalogFindings(t *testing.T) {
	r := kubescapeInsecureDeployment()
	fs, cs, err := NewKubescapeControlAnalyzer().Analyze(context.Background(), Input{
		Namespace: "ns",
		Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, rule := range []string{"KS-C-0017", "KS-C-0018", "KS-C-0034", "KS-C-0044", "KS-C-0056", "KS-C-0062"} {
		if !hasRule(fs, rule) {
			t.Fatalf("missing %s in %+v", rule, fs)
		}
	}
	f := findRule(fs, "KS-C-0017")
	if f == nil {
		t.Fatal("missing KS-C-0017")
	}
	if f.Source != "HelmTrace" || f.VerificationMethod != findings.VerificationStatic {
		t.Fatalf("unexpected attribution: %+v", f)
	}
	if f.Resource.Namespace != "ns" || f.Resource.Kind != "Deployment" || f.Resource.Name != "dep" {
		t.Fatalf("unexpected resource: %+v", f.Resource)
	}
	if !strings.Contains(f.EvidenceSource.Detail, "control=C-0017") ||
		!strings.Contains(f.EvidenceSource.Detail, "framework=") {
		t.Fatalf("control/framework metadata missing from evidence: %+v", f.EvidenceSource)
	}
	if f.Recommendation == "" {
		t.Fatal("expected remediation recommendation")
	}
	assertCheckStatus(t, cs, "kubescape-controls", findings.CheckCompleted)
}

func TestKubescapeControlAnalyzerInfersUnknownServiceAccount(t *testing.T) {
	r := deployWithPodSpec("dep", "ns", map[string]any{
		"serviceAccountName": "app-sa",
		"containers":         []any{map[string]any{"name": "app", "image": "nginx:1.25"}},
	})
	fs, _, _ := NewKubescapeControlAnalyzer().Analyze(context.Background(), Input{
		Namespace: "ns",
		Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}},
	})
	f := findRule(fs, "KS-C-0034")
	if f == nil {
		t.Fatalf("expected KS-C-0034, got %+v", fs)
	}
	if f.VerificationStatus != findings.StatusInferred || f.Confidence != findings.ConfidenceMedium {
		t.Fatalf("expected inferred/medium for unknown ServiceAccount, got %+v", f)
	}
}

func TestKubescapeLiveAnalyzerUsesKubernetesAPIVerification(t *testing.T) {
	r := kubescapeInsecureDeployment()
	fs, cs, err := NewKubescapeLiveAnalyzer().Analyze(context.Background(), Input{
		Namespace:     "ns",
		LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{r}},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	f := findRule(fs, "KS-C-0017")
	if f == nil {
		t.Fatalf("expected live KS-C-0017, got %+v", fs)
	}
	if f.VerificationMethod != findings.VerificationKubernetesAPI {
		t.Fatalf("expected kubernetes-api verification, got %s", f.VerificationMethod)
	}
	if f.EvidenceSource.Type != "kubernetes-api" {
		t.Fatalf("expected kubernetes-api evidence, got %+v", f.EvidenceSource)
	}
	assertCheckStatus(t, cs, "kubescape-controls-live", findings.CheckCompleted)
}

func TestKubescapeLiveAnalyzerWithoutInventoryIsNotApplicable(t *testing.T) {
	_, cs, err := NewKubescapeLiveAnalyzer().Analyze(context.Background(), Input{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	assertCheckStatus(t, cs, "kubescape-controls-live", findings.CheckNotApplicable)
}

func TestKubescapeControlIDsAreSorted(t *testing.T) {
	ids := KubescapeControlIDs()
	if len(ids) != len(kubescapeControls) {
		t.Fatalf("expected %d IDs, got %d", len(kubescapeControls), len(ids))
	}
	for i := 1; i < len(ids); i++ {
		if ids[i-1] >= ids[i] {
			t.Fatalf("IDs not sorted: %v", ids)
		}
	}
}
