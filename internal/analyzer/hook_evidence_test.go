package analyzer

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/helm"
)

func TestHookResourcesAreAnalyzedWithHookEvidence(t *testing.T) {
	r := helm.NewRenderer()
	_, inv, _, err := r.RenderAndInventory(helm.RenderOptions{ChartPath: filepath.Join("..", "..", "testdata", "charts", "hooks")})
	if err != nil {
		t.Fatalf("render: %v", err)
	}

	fs, checks, err := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Inventory: inv, RenderedInventory: inv})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	if len(checks) == 0 || checks[0].Status != "completed" {
		t.Fatalf("expected completed analyzer check, got %+v", checks)
	}

	preInstall := -1
	sawDeployment := false
	sawPostInstall := false
	for i := range fs {
		f := &fs[i]
		switch {
		case f.Resource.Kind == "Deployment":
			sawDeployment = true
		case f.Resource.Kind == "Job" && f.Resource.Name == "helmtrace-release-pre-install" && f.RuleID == "HT-SEC-001":
			preInstall = i
		case f.Resource.Kind == "Job" && f.Resource.Name == "helmtrace-release-post-install":
			sawPostInstall = true
		}
	}
	if preInstall < 0 {
		t.Fatalf("expected pre-install hook Job findings, got %+v", fs)
	}
	if !sawDeployment {
		t.Fatalf("expected normal Deployment findings to be preserved")
	}
	if !sawPostInstall {
		t.Fatalf("expected post-install hook Job findings, got %+v", fs)
	}
	f := fs[preInstall]
	if f.RuleID != "HT-SEC-001" {
		t.Fatalf("expected privileged hook finding HT-SEC-001, got %+v", f)
	}
	if !strings.Contains(f.EvidenceSource.Reference, "pre-install-job.yaml") {
		t.Fatalf("expected hook template reference, got %+v", f.EvidenceSource)
	}
	if !strings.Contains(f.EvidenceSource.Detail, "hook=true") {
		t.Fatalf("expected hook evidence marker, got %+v", f.EvidenceSource)
	}
	if !strings.Contains(f.EvidenceSource.Detail, "hookEvents=pre-install") {
		t.Fatalf("expected hook event evidence, got %+v", f.EvidenceSource)
	}
}
