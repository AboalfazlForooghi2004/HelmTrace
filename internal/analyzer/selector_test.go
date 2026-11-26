package analyzer

import (
	"context"
	"testing"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

func TestSelectorAnalyzer_NoMatch(t *testing.T) {
	inv := &manifest.Inventory{Resources: []manifest.Resource{
		svc("svc-a", "ns", map[string]string{"app": "a"}),
		deploy("dep-b", "ns", map[string]string{"app": "b"}),
	}}
	fnds, checks, err := NewSelectorAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(fnds, "HT-SVC-002") {
		t.Fatalf("expected HT-SVC-002, got %+v", fnds)
	}
	assertCheckStatus(t, checks, "selector-analysis", findings.CheckCompleted)
	assertCheckStatus(t, checks, "selector-live-backends", findings.CheckSkipped)
	for _, f := range fnds {
		if f.VerificationMethod != findings.VerificationStatic {
			t.Fatalf("expected static verification: %+v", f)
		}
		if f.EvidenceSource.Type != "manifest" {
			t.Fatalf("expected manifest evidence source: %+v", f)
		}
	}
}

func TestSelectorAnalyzer_MultiWorkload(t *testing.T) {
	inv := &manifest.Inventory{Resources: []manifest.Resource{
		svc("svc-a", "ns", map[string]string{"app": "shared"}),
		deploy("dep-a", "ns", map[string]string{"app": "shared"}),
		deploy("dep-b", "ns", map[string]string{"app": "shared"}),
	}}
	fnds, _, err := NewSelectorAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if err != nil {
		t.Fatal(err)
	}
	f := findRule(fnds, "HT-SVC-003")
	if f == nil {
		t.Fatalf("expected HT-SVC-003, got %+v", fnds)
	}
	if f.VerificationStatus != findings.StatusConfirmed {
		t.Fatalf("unexpected status: %+v", f)
	}
	if f.Severity != findings.SeverityMedium {
		t.Fatalf("unexpected severity: %+v", f)
	}
}

func TestSelectorAnalyzer_EmptySelector(t *testing.T) {
	inv := &manifest.Inventory{Resources: []manifest.Resource{svc("svc-a", "ns", map[string]string{})}}
	fnds, _, err := NewSelectorAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(fnds, "HT-SVC-001") {
		t.Fatalf("expected HT-SVC-001, got %+v", fnds)
	}
}

func TestSelectorAnalyzer_Overlap(t *testing.T) {
	inv := &manifest.Inventory{Resources: []manifest.Resource{
		svc("svc-a", "ns", map[string]string{"app": "web"}),
		svc("svc-b", "ns", map[string]string{"app": "web", "tier": "frontend"}),
		deploy("dep-a", "ns", map[string]string{"app": "web", "tier": "frontend"}),
	}}
	fnds, _, _ := NewSelectorAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if !hasRule(fnds, "HT-SVC-004") {
		t.Fatalf("expected HT-SVC-004, got %+v", fnds)
	}
}

func TestSelectorAnalyzer_NamespaceBoundary(t *testing.T) {
	inv := &manifest.Inventory{Resources: []manifest.Resource{
		svc("svc-a", "ns1", map[string]string{"app": "a"}),
		deploy("dep-a", "ns2", map[string]string{"app": "a"}),
	}}
	fnds, _, _ := NewSelectorAnalyzer().Analyze(context.Background(), Input{Namespace: "ns1", Inventory: inv})
	if !hasRule(fnds, "HT-SVC-002") {
		t.Fatalf("expected no match across namespaces, got %+v", fnds)
	}
}

func hasRule(fnds []findings.Finding, rule string) bool { return findRule(fnds, rule) != nil }
func findRule(fnds []findings.Finding, rule string) *findings.Finding {
	for i := range fnds {
		if fnds[i].RuleID == rule {
			return &fnds[i]
		}
	}
	return nil
}
func assertCheckStatus(t *testing.T, checks []findings.CheckResult, name string, status findings.CheckStatus) {
	t.Helper()
	for _, c := range checks {
		if c.Name == name {
			if c.Status != status {
				t.Fatalf("check %s status=%s want %s", name, c.Status, status)
			}
			return
		}
	}
	t.Fatalf("check %s not found in %+v", name, checks)
}

func svc(name, ns string, selector map[string]string) manifest.Resource {
	sel := map[string]any{}
	for k, v := range selector {
		sel[k] = v
	}
	return manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: ns, Name: name, Source: manifest.SourceRef{TemplatePath: "templates/svc.yaml"}, Raw: map[string]any{"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"name": name, "namespace": ns}, "spec": map[string]any{"selector": sel, "ports": []any{map[string]any{"port": 80, "targetPort": 8080}}}}}
}

func deploy(name, ns string, labels map[string]string) manifest.Resource {
	lbl := map[string]any{}
	for k, v := range labels {
		lbl[k] = v
	}
	return manifest.Resource{APIVersion: "apps/v1", Kind: "Deployment", Namespace: ns, Name: name, Source: manifest.SourceRef{TemplatePath: "templates/deploy.yaml"}, Raw: map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": name, "namespace": ns},
		"spec": map[string]any{"selector": map[string]any{"matchLabels": lbl}, "template": map[string]any{"metadata": map[string]any{"labels": lbl}, "spec": map[string]any{"containers": []any{map[string]any{"name": "app", "image": "nginx", "ports": []any{map[string]any{"containerPort": 8080, "protocol": "TCP"}}}}}}}},
	}
}
