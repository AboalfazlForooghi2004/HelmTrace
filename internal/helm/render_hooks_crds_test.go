package helm

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
)

func renderFixture(t *testing.T, name string) (*RenderResult, *manifest.Inventory, []string) {
	t.Helper()
	r := NewRenderer()
	res, inv, warnings, err := r.RenderAndInventory(RenderOptions{ChartPath: filepath.Join("..", "..", "testdata", "charts", name)})
	if err != nil {
		t.Fatalf("render %s: %v", name, err)
	}
	return res, inv, warnings
}

func findResource(inv *manifest.Inventory, kind, name string) *manifest.Resource {
	for i := range inv.Resources {
		if strings.EqualFold(inv.Resources[i].Kind, kind) && inv.Resources[i].Name == name {
			return &inv.Resources[i]
		}
	}
	return nil
}

func countKind(inv *manifest.Inventory, kind string) int {
	n := 0
	for _, r := range inv.Resources {
		if strings.EqualFold(r.Kind, kind) {
			n++
		}
	}
	return n
}

func TestRenderAndInventoryIncludesHookResources(t *testing.T) {
	res, inv, warnings := renderFixture(t, "hooks")

	pre := findResource(inv, "Job", "helmtrace-release-pre-install")
	if pre == nil {
		t.Fatalf("expected pre-install hook Job in inventory, got %+v", inv.Resources)
	}
	post := findResource(inv, "Job", "helmtrace-release-post-install")
	if post == nil {
		t.Fatalf("expected post-install hook Job in inventory, got %+v", inv.Resources)
	}

	for _, r := range []*manifest.Resource{pre, post} {
		if !r.Source.Hook {
			t.Fatalf("expected hook marker on %s/%s: %+v", r.Kind, r.Name, r.Source)
		}
		if r.Source.TemplatePath == "" || !strings.Contains(r.Source.TemplatePath, "/templates/") {
			t.Fatalf("expected hook template source path, got %+v", r.Source)
		}
	}
	if got := pre.Annotations["helm.sh/hook"]; got != "pre-install" {
		t.Fatalf("expected pre-install hook annotation preserved, got %q", got)
	}
	if got := post.Annotations["helm.sh/hook"]; got != "post-install" {
		t.Fatalf("expected post-install hook annotation preserved, got %q", got)
	}
	if got := pre.Annotations["helm.sh/hook-delete-policy"]; got != "before-hook-creation" {
		t.Fatalf("expected hook delete policy annotation preserved, got %q", got)
	}

	if findResource(inv, "Deployment", "helmtrace-release-app") == nil {
		t.Fatalf("expected normal Deployment alongside hooks, got %+v", inv.Resources)
	}
	if len(inv.Resources) != 3 {
		t.Fatalf("expected 3 resources (deployment + 2 hooks), got %d: %+v", len(inv.Resources), inv.Resources)
	}

	hookFiles := 0
	for _, f := range res.Files {
		if f.Hook {
			hookFiles++
			if !strings.Contains(f.Content, "helm.sh/hook") {
				t.Fatalf("expected hook annotations in rendered hook file %q", f.TemplatePath)
			}
		}
	}
	if hookFiles != 2 {
		t.Fatalf("expected 2 rendered hook files, got %d", hookFiles)
	}

	assertNoCoverageWarnings(t, warnings)
}

func TestRenderAndInventoryIncludesChartCRDs(t *testing.T) {
	_, inv, warnings := renderFixture(t, "crds")

	crd := findResource(inv, "CustomResourceDefinition", "widgets.example.com")
	if crd == nil {
		t.Fatalf("expected CRD from crds/ in inventory, got %+v", inv.Resources)
	}
	if !strings.Contains(crd.Source.TemplatePath, "crds/widgets.yaml") {
		t.Fatalf("expected CRD source under crds/, got %+v", crd.Source)
	}
	if crd.Namespace != "" {
		t.Fatalf("expected cluster-scoped CRD namespace empty, got %q", crd.Namespace)
	}
	if crd.Source.Hook {
		t.Fatalf("CRD must not be marked as a hook: %+v", crd.Source)
	}
	if findResource(inv, "ConfigMap", "helmtrace-release-settings") == nil {
		t.Fatalf("expected normal ConfigMap alongside CRD, got %+v", inv.Resources)
	}
	if len(inv.Resources) != 2 {
		t.Fatalf("expected 2 resources (configmap + CRD), got %d: %+v", len(inv.Resources), inv.Resources)
	}
	assertNoCoverageWarnings(t, warnings)
}

func TestRenderAndInventoryIncludesSubchartHooksAndCRDs(t *testing.T) {
	_, inv, warnings := renderFixture(t, "subchart-hooks-crds")

	hook := findResource(inv, "Job", "helmtrace-release-child-post-install")
	if hook == nil || !hook.Source.Hook {
		t.Fatalf("expected subchart hook Job marked as hook, got %+v", hook)
	}
	if !strings.Contains(hook.Source.TemplatePath, "charts/child/templates/post-install-hook.yaml") {
		t.Fatalf("expected subchart hook template path, got %+v", hook.Source)
	}

	crd := findResource(inv, "CustomResourceDefinition", "gadgets.example.com")
	if crd == nil {
		t.Fatalf("expected subchart CRD in inventory, got %+v", inv.Resources)
	}
	if !strings.Contains(crd.Source.TemplatePath, "charts/child/crds/gadgets.yaml") {
		t.Fatalf("expected subchart CRD source path, got %+v", crd.Source)
	}

	if findResource(inv, "ConfigMap", "helmtrace-release-parent") == nil {
		t.Fatalf("expected parent resource in inventory")
	}
	if findResource(inv, "Service", "helmtrace-release-child") == nil {
		t.Fatalf("expected subchart normal resource in inventory")
	}
	if len(inv.Resources) != 4 {
		t.Fatalf("expected 4 resources, got %d: %+v", len(inv.Resources), inv.Resources)
	}
	assertNoCoverageWarnings(t, warnings)
}

func TestRenderAndInventoryDeduplicatesResources(t *testing.T) {
	_, inv, warnings := renderFixture(t, "duplicate-crds")

	if got := countKind(inv, "CustomResourceDefinition"); got != 1 {
		t.Fatalf("expected duplicate CRD to appear once, got %d: %+v", got, inv.Resources)
	}
	if findResource(inv, "ConfigMap", "helmtrace-release-settings") == nil {
		t.Fatalf("expected normal resource alongside deduplicated CRD")
	}

	found := false
	for _, w := range warnings {
		if strings.Contains(w, "duplicate resource") && strings.Contains(w, "widgets.example.com") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected explicit duplicate-resource warning, got %v", warnings)
	}
}

func TestRenderSucceedsWithoutClusterAccess(t *testing.T) {
	// Point kubeconfig at a nonexistent file: any attempt to contact a cluster
	// would fail the render instead of silently succeeding.
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "does-not-exist"))
	t.Setenv("HOME", t.TempDir())

	r := NewRenderer()
	res, inv, _, err := r.RenderAndInventory(RenderOptions{ChartPath: filepath.Join("..", "..", "testdata", "charts", "subchart-hooks-crds")})
	if err != nil {
		t.Fatalf("local render must not need a cluster: %v", err)
	}
	if len(res.Files) == 0 || len(inv.Resources) == 0 {
		t.Fatalf("expected rendered output without cluster access")
	}
}

func assertNoCoverageWarnings(t *testing.T, warnings []string) {
	t.Helper()
	for _, w := range warnings {
		lower := strings.ToLower(w)
		if strings.Contains(lower, "hooks are not rendered") || strings.Contains(lower, "crds are not included") {
			t.Fatalf("generic hooks/CRDs coverage warning should be gone, got %q", w)
		}
	}
}
