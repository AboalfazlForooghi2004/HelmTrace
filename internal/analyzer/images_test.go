package analyzer

import (
	"context"
	"testing"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

func TestImageAnalyzer_LatestAndMissingTag(t *testing.T) {
	r := deployWithPodSpec("dep", "ns", map[string]any{"containers": []any{
		map[string]any{"name": "latest", "image": "nginx:latest"},
		map[string]any{"name": "untagged", "image": "nginx"},
		map[string]any{"name": "pinned", "image": "nginx:1.27.0"},
	}})
	fnds, checks, err := NewImageAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(fnds) != 2 {
		t.Fatalf("expected 2 findings, got %+v", fnds)
	}
	if f := findRule(fnds, "HT-IMG-001"); f == nil || f.Severity != findings.SeverityMedium {
		t.Fatalf("expected medium HT-IMG-001, got %+v", fnds)
	}
	if f := findRule(fnds, "HT-IMG-002"); f == nil || f.Severity != findings.SeverityMedium {
		t.Fatalf("expected medium HT-IMG-002, got %+v", fnds)
	}
	assertCheckStatus(t, checks, "image-analysis", findings.CheckCompleted)
}

func TestImageAnalyzer_RegistryPortAndDigestAreAccepted(t *testing.T) {
	r := deployWithPodSpec("dep", "ns", map[string]any{"containers": []any{
		map[string]any{"name": "registry-port", "image": "registry.example.com:5000/team/app:1.2.3"},
		map[string]any{"name": "digest", "image": "nginx@sha256:0123456789abcdef"},
	}})
	fnds, _, _ := NewImageAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	if len(fnds) != 0 {
		t.Fatalf("expected no findings, got %+v", fnds)
	}
}

func TestImageAnalyzer_EmptyTagIsMissing(t *testing.T) {
	r := deployWithPodSpec("dep", "ns", map[string]any{"containers": []any{
		map[string]any{"name": "empty-tag", "image": "nginx:"},
		map[string]any{"name": "empty-digest", "image": "nginx@sha256:"},
	}})
	fnds, _, _ := NewImageAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	if len(fnds) != 2 {
		t.Fatalf("expected 2 HT-IMG-002 findings, got %+v", fnds)
	}
	for _, f := range fnds {
		if f.RuleID != "HT-IMG-002" {
			t.Fatalf("unexpected rule: %+v", f)
		}
	}
}

func TestCollectImagesDeduplicatesAndPreservesReferences(t *testing.T) {
	inv := &manifest.Inventory{Resources: []manifest.Resource{
		deployWithPodSpec("dep", "ns", map[string]any{"containers": []any{
			map[string]any{"name": "a", "image": "busybox:1.36"},
			map[string]any{"name": "b", "image": "nginx:1.25"},
			map[string]any{"name": "c", "image": "busybox:1.36"},
			map[string]any{"name": "d", "image": "app@sha256:abcdef"},
		}}),
	}}
	got := CollectImages(inv)
	want := []string{"app@sha256:abcdef", "busybox:1.36", "nginx:1.25"}
	if len(got) != len(want) {
		t.Fatalf("expected %d unique images, got %v", len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("expected %v, got %v", want, got)
		}
	}
}

func TestImageAnalyzer_NilInventoryFails(t *testing.T) {
	_, checks, err := NewImageAnalyzer().Analyze(context.Background(), Input{})
	if err != nil {
		t.Fatal(err)
	}
	assertCheckStatus(t, checks, "image-analysis", findings.CheckFailed)
}
