package helm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderAndInventoryFixtureValidChart(t *testing.T) {
	r := NewRenderer()
	res, inv, warnings, err := r.RenderAndInventory(RenderOptions{ChartPath: filepath.Join("..", "..", "testdata", "charts", "valid"), Namespace: "fixture-ns"})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if res.ChartName != "valid-chart" {
		t.Fatalf("unexpected chart: %s", res.ChartName)
	}
	if len(inv.Resources) != 2 {
		t.Fatalf("expected 2 resources, got %d", len(inv.Resources))
	}
	if hasWarning(warnings, "hooks are not rendered") || hasWarning(warnings, "CRDs are not included") {
		t.Fatalf("generic hooks/CRDs warnings should be removed, got: %v", warnings)
	}
	for _, resource := range inv.Resources {
		if resource.Namespace != "fixture-ns" {
			t.Fatalf("namespace not applied: %+v", resource)
		}
		if resource.Source.ChartPath == "" {
			t.Fatalf("missing source chart path: %+v", resource.Source)
		}
		if !strings.Contains(resource.Source.TemplatePath, "valid-chart/templates/") {
			t.Fatalf("expected actual template source path, got: %+v", resource.Source)
		}
	}
}

func hasWarning(warnings []string, needle string) bool {
	for _, w := range warnings {
		if strings.Contains(w, needle) {
			return true
		}
	}
	return false
}

func TestRenderAndInventoryValuesOverrideFixture(t *testing.T) {
	valuesFile := filepath.Join(t.TempDir(), "override.yaml")
	if err := os.WriteFile(valuesFile, []byte("replicaCount: 5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := NewRenderer()
	res, _, _, err := r.RenderAndInventory(RenderOptions{ChartPath: filepath.Join("..", "..", "testdata", "charts", "values-override"), ValuesFiles: []string{valuesFile}})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	found := false
	for _, f := range res.Files {
		if strings.Contains(f.Content, "replicas: 5") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected replicas override in rendered output")
	}
}
