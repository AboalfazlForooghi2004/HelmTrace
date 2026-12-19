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

// A Service that selects exactly one rendered workload is the negative control
// for HT-SVC-003: a single intended backend must not be reported as ambiguity.
func TestSelectorAnalyzer_SingleWorkloadNotReportedAsAmbiguous(t *testing.T) {
	inv := &manifest.Inventory{Resources: []manifest.Resource{
		svc("svc-a", "ns", map[string]string{"app": "web"}),
		deploy("dep-a", "ns", map[string]string{"app": "web"}),
	}}
	fnds, _, err := NewSelectorAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(fnds, "HT-SVC-002") || hasRule(fnds, "HT-SVC-003") {
		t.Fatalf("a Service selecting one matching workload must not be reported as no-match or ambiguous: %+v", fnds)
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

func TestSelectorAnalyzer_ExternalNameSelectorless(t *testing.T) {
	r := svc("ext", "ns", map[string]string{})
	r.Raw["spec"].(map[string]any)["type"] = "ExternalName"
	r.Raw["spec"].(map[string]any)["externalName"] = "db.example.com"
	inv := &manifest.Inventory{Resources: []manifest.Resource{r}}
	fnds, _, err := NewSelectorAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if err != nil {
		t.Fatal(err)
	}
	f := findRule(fnds, "HT-SVC-001")
	if f == nil {
		t.Fatalf("expected HT-SVC-001, got %+v", fnds)
	}
	if f.VerificationStatus != findings.StatusInferred || f.Severity != findings.SeverityLow {
		t.Fatalf("ExternalName selectorless should be low/inferred: %+v", f)
	}
}

func TestSelectorAnalyzer_NonSubsetOverlapReported(t *testing.T) {
	inv := &manifest.Inventory{Resources: []manifest.Resource{
		svc("svc-a", "ns", map[string]string{"app": "web", "tier": "frontend"}),
		svc("svc-b", "ns", map[string]string{"app": "web", "track": "stable"}),
		deploy("dep-a", "ns", map[string]string{"app": "web", "tier": "frontend", "track": "stable"}),
	}}
	fnds, _, _ := NewSelectorAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if !hasRule(fnds, "HT-SVC-004") {
		t.Fatalf("expected HT-SVC-004 for non-subset overlapping selectors with shared workload, got %+v", fnds)
	}
}

func TestSelectorAnalyzer_NodePortExposure(t *testing.T) {
	s := svc("svc-a", "ns", map[string]string{"app": "a"})
	s.Raw["spec"].(map[string]any)["type"] = "NodePort"
	s.Raw["spec"].(map[string]any)["ports"] = []any{map[string]any{"port": 80, "nodePort": 30080}}
	inv := &manifest.Inventory{Resources: []manifest.Resource{s, deploy("dep-a", "ns", map[string]string{"app": "a"})}}
	fnds, _, _ := NewSelectorAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	f := findRule(fnds, "HT-SVC-005")
	if f == nil || f.Severity != findings.SeverityLow {
		t.Fatalf("expected low HT-SVC-005, got %+v", fnds)
	}
}

func TestSelectorAnalyzer_LoadBalancerExposure(t *testing.T) {
	s := svc("svc-a", "ns", map[string]string{"app": "a"})
	s.Raw["spec"].(map[string]any)["type"] = "LoadBalancer"
	inv := &manifest.Inventory{Resources: []manifest.Resource{s, deploy("dep-a", "ns", map[string]string{"app": "a"})}}
	fnds, _, _ := NewSelectorAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	f := findRule(fnds, "HT-SVC-006")
	if f == nil || f.Severity != findings.SeverityMedium {
		t.Fatalf("expected medium HT-SVC-006, got %+v", fnds)
	}
}

func TestSelectorAnalyzer_ExternalIPsExposure(t *testing.T) {
	s := svc("svc-a", "ns", map[string]string{"app": "a"})
	s.Raw["spec"].(map[string]any)["externalIPs"] = []any{"203.0.113.10"}
	inv := &manifest.Inventory{Resources: []manifest.Resource{s, deploy("dep-a", "ns", map[string]string{"app": "a"})}}
	fnds, _, _ := NewSelectorAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if !hasRule(fnds, "HT-SVC-006") {
		t.Fatalf("expected HT-SVC-006, got %+v", fnds)
	}
}

func TestSelectorAnalyzer_ClusterIPNotReportedAsExposure(t *testing.T) {
	inv := &manifest.Inventory{Resources: []manifest.Resource{svc("svc-a", "ns", map[string]string{"app": "a"}), deploy("dep-a", "ns", map[string]string{"app": "a"})}}
	fnds, _, _ := NewSelectorAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if hasRule(fnds, "HT-SVC-005") || hasRule(fnds, "HT-SVC-006") {
		t.Fatalf("unexpected exposure finding: %+v", fnds)
	}
}

func TestSelectorsIntersectSymmetric(t *testing.T) {
	base := map[string]string{"app": "web", "role": ""}
	for _, tc := range []struct {
		name  string
		other map[string]string
		want  bool
	}{
		{"disjoint", map[string]string{"tier": "edge"}, true},
		{"shared empty value", map[string]string{"role": ""}, true},
		{"conflicting value", map[string]string{"app": "api"}, false},
		{"empty versus nonempty", map[string]string{"role": "api"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			forward := selectorsIntersect(base, tc.other)
			reverse := selectorsIntersect(tc.other, base)
			if forward != tc.want || reverse != tc.want {
				t.Fatalf("forward=%t reverse=%t, want both %t", forward, reverse, tc.want)
			}
		})
	}
}
