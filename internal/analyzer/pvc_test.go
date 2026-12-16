package analyzer

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

func TestPVCCoverageWarnsWhenWorkloadHasNoPVC(t *testing.T) {
	r := deployWithPodSpec("web", "ns", map[string]any{
		"containers": []any{map[string]any{"name": "app", "image": "nginx:1.25"}},
	})
	fs, cs, err := NewPVCCoverageAnalyzer().Analyze(context.Background(), Input{
		ChartPath: "testdata/charts/valid",
		Namespace: "ns",
		Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	f := findRule(fs, "HT-PVC-001")
	if f == nil {
		t.Fatalf("expected HT-PVC-001, got %+v", fs)
	}
	if f.Severity != findings.SeverityInfo || f.Category != findings.CategoryStorage {
		t.Fatalf("expected informational configuration warning, got %+v", f)
	}
	if f.VerificationStatus != findings.StatusInferred {
		t.Fatalf("expected inferred status for rendered-manifest coverage, got %+v", f)
	}
	if f.Resource.Kind != "HelmChart" || f.Resource.Name != "valid" {
		t.Fatalf("unexpected chart resource: %+v", f.Resource)
	}
	assertCheckStatus(t, cs, "pvc-coverage", findings.CheckCompleted)
}

func TestPVCCoverageSuppressesWhenPVCExists(t *testing.T) {
	r := deployWithPodSpec("web", "ns", map[string]any{
		"containers": []any{map[string]any{"name": "app", "image": "nginx:1.25"}},
	})
	pvc := manifest.Resource{APIVersion: "v1", Kind: "PersistentVolumeClaim", Namespace: "ns", Name: "data"}
	fs, cs, _ := NewPVCCoverageAnalyzer().Analyze(context.Background(), Input{
		ChartPath: "chart",
		Namespace: "ns",
		Inventory: &manifest.Inventory{Resources: []manifest.Resource{r, pvc}},
	})
	if len(fs) != 0 {
		t.Fatalf("expected no PVC warning, got %+v", fs)
	}
	assertCheckStatus(t, cs, "pvc-coverage", findings.CheckCompleted)
}

func TestPVCCoverageSuppressesStatefulSetVolumeClaimTemplates(t *testing.T) {
	sts := manifest.Resource{
		APIVersion: "apps/v1", Kind: "StatefulSet", Namespace: "ns", Name: "db",
		Raw: map[string]any{"spec": map[string]any{
			"volumeClaimTemplates": []any{map[string]any{"metadata": map[string]any{"name": "data"}}},
			"template": map[string]any{"spec": map[string]any{
				"containers": []any{map[string]any{"name": "db", "image": "postgres:16"}},
			}},
		}},
	}
	fs, cs, _ := NewPVCCoverageAnalyzer().Analyze(context.Background(), Input{
		ChartPath: "chart",
		Namespace: "ns",
		Inventory: &manifest.Inventory{Resources: []manifest.Resource{sts}},
	})
	if len(fs) != 0 {
		t.Fatalf("expected volumeClaimTemplates to suppress warning, got %+v", fs)
	}
	assertCheckStatus(t, cs, "pvc-coverage", findings.CheckCompleted)
}

func TestPVCCoverageSuppressesEphemeralVolumeClaimTemplate(t *testing.T) {
	r := deployWithPodSpec("web", "ns", map[string]any{
		"containers": []any{map[string]any{"name": "app", "image": "nginx:1.25"}},
		"volumes": []any{map[string]any{
			"name": "cache",
			"ephemeral": map[string]any{
				"volumeClaimTemplate": map[string]any{"spec": map[string]any{}},
			},
		}},
	})
	fs, _, _ := NewPVCCoverageAnalyzer().Analyze(context.Background(), Input{
		ChartPath: "chart",
		Namespace: "ns",
		Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}},
	})
	if len(fs) != 0 {
		t.Fatalf("expected ephemeral volumeClaimTemplate to suppress warning, got %+v", fs)
	}
}

func TestPVCCoverageNotApplicableWithoutChartPath(t *testing.T) {
	r := deployWithPodSpec("web", "ns", map[string]any{
		"containers": []any{map[string]any{"name": "app", "image": "nginx:1.25"}},
	})
	fs, cs, _ := NewPVCCoverageAnalyzer().Analyze(context.Background(), Input{
		Namespace: "ns",
		Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}},
	})
	if len(fs) != 0 {
		t.Fatalf("expected no warning for release-only analysis, got %+v", fs)
	}
	assertCheckStatus(t, cs, "pvc-coverage", findings.CheckNotApplicable)
}

func TestPVCCoverageNotApplicableWithoutWorkloads(t *testing.T) {
	cm := manifest.Resource{APIVersion: "v1", Kind: "ConfigMap", Namespace: "ns", Name: "cm"}
	fs, cs, _ := NewPVCCoverageAnalyzer().Analyze(context.Background(), Input{
		ChartPath: "chart",
		Namespace: "ns",
		Inventory: &manifest.Inventory{Resources: []manifest.Resource{cm}},
	})
	if len(fs) != 0 {
		t.Fatalf("expected no warning for chart without workloads, got %+v", fs)
	}
	assertCheckStatus(t, cs, "pvc-coverage", findings.CheckNotApplicable)
}

func TestPVCCoverageWarnsButNotesExternalClaimReference(t *testing.T) {
	r := deployWithPodSpec("web", "ns", map[string]any{
		"containers": []any{map[string]any{"name": "app", "image": "nginx:1.25"}},
		"volumes": []any{map[string]any{
			"name":                  "external",
			"persistentVolumeClaim": map[string]any{"claimName": "shared-data"},
		}},
	})
	fs, _, _ := NewPVCCoverageAnalyzer().Analyze(context.Background(), Input{
		ChartPath: "chart",
		Namespace: "ns",
		Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}},
	})
	f := findRule(fs, "HT-PVC-001")
	if f == nil {
		t.Fatalf("expected HT-PVC-001, got %+v", fs)
	}
	if !strings.Contains(f.Evidence, "externalPersistentVolumeClaimReferences=1") {
		t.Fatalf("expected external claim count in evidence, got %q", f.Evidence)
	}
}

func TestChartNameFromPathUsesMetadata(t *testing.T) {
	dir := t.TempDir()
	// Directory name differs from chart metadata name.
	if err := os.MkdirAll(dir+"/renamed-dir", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/renamed-dir/Chart.yaml", []byte("apiVersion: v2\nname: canonical-name\nversion: 1.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := chartNameFromPath(dir + "/renamed-dir"); got != "canonical-name" {
		t.Fatalf("expected metadata name, got %q", got)
	}
	// Fallback when metadata cannot be loaded.
	if got := chartNameFromPath("chart"); got != "chart" {
		t.Fatalf("expected fallback name, got %q", got)
	}
}
