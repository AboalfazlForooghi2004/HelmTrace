package analyzer

import (
	"context"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

func TestNetworkPolicyAnalyzer_NoPolicy(t *testing.T) {
	inv := &manifest.Inventory{Resources: []manifest.Resource{deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, checks, err := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(fs, "HT-NETPOL-001") {
		t.Fatalf("expected HT-NETPOL-001, got %+v", fs)
	}
	if len(checks) != 1 || checks[0].Status != findings.CheckCompleted {
		t.Fatalf("checks=%+v", checks)
	}
	for _, f := range fs {
		if f.VerificationMethod != findings.VerificationStatic {
			t.Fatalf("expected static: %+v", f)
		}
	}
}

func TestNetworkPolicyAnalyzer_PolicySelectsNoWorkload(t *testing.T) {
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "missing"}}, []string{"Ingress"}, []any{map[string]any{}}, nil)
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if !hasRule(fs, "HT-NETPOL-002") {
		t.Fatalf("expected HT-NETPOL-002, got %+v", fs)
	}
}

func TestNetworkPolicyAnalyzer_EgressIsolationMissing(t *testing.T) {
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress"}, []any{map[string]any{}}, nil)
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if hasRule(fs, "HT-NETPOL-001") {
		t.Fatalf("workload should be selected by policy: %+v", fs)
	}
	f := findRule(fs, "HT-NETPOL-003")
	if f == nil || !containsStr(f.Evidence, "egressIsolated=false") {
		t.Fatalf("expected egress isolation gap, got %+v", fs)
	}
}

func TestNetworkPolicyAnalyzer_MultiplePoliciesUnion(t *testing.T) {
	np1 := networkPolicy("np1", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress"}, []any{map[string]any{}}, nil)
	np2 := networkPolicy("np2", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Egress"}, nil, []any{map[string]any{}})
	inv := &manifest.Inventory{Resources: []manifest.Resource{np1, np2, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if hasRule(fs, "HT-NETPOL-001") || hasRule(fs, "HT-NETPOL-003") {
		t.Fatalf("union of ingress+egress should be covered: %+v", fs)
	}
}

func TestNetworkPolicyAnalyzer_EmptyPodSelectorSelectsAllInNamespace(t *testing.T) {
	np := networkPolicy("np", "ns", map[string]any{}, []string{"Ingress", "Egress"}, []any{map[string]any{}}, []any{map[string]any{}})
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if hasRule(fs, "HT-NETPOL-001") || hasRule(fs, "HT-NETPOL-002") {
		t.Fatalf("empty podSelector should select all pods in namespace: %+v", fs)
	}
}

func networkPolicy(name, ns string, podSelector map[string]any, policyTypes []string, ingress, egress []any) manifest.Resource {
	spec := map[string]any{"podSelector": podSelector}
	if len(policyTypes) > 0 {
		pts := make([]any, 0, len(policyTypes))
		for _, p := range policyTypes {
			pts = append(pts, p)
		}
		spec["policyTypes"] = pts
	}
	if ingress != nil {
		spec["ingress"] = ingress
	}
	if egress != nil {
		spec["egress"] = egress
	}
	return manifest.Resource{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy", Namespace: ns, Name: name, Source: manifest.SourceRef{TemplatePath: "templates/netpol.yaml"}, Raw: map[string]any{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": map[string]any{"name": name, "namespace": ns}, "spec": spec}}
}

func containsStr(s, sub string) bool { return strings.Contains(s, sub) }

func TestNetworkPolicyAnalyzer_PolicyTypesDefaultIngress(t *testing.T) {
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, nil, []any{map[string]any{}}, nil)
	delete(np.Raw["spec"].(map[string]any), "policyTypes")
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	f := findRule(fs, "HT-NETPOL-003")
	if f == nil || !containsStr(f.Evidence, "egressIsolated=false") {
		t.Fatalf("default ingress policy should report missing egress isolation: %+v", fs)
	}
}

func TestNetworkPolicyAnalyzer_ExplicitIngressEgressCoverage(t *testing.T) {
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress", "Egress"}, []any{map[string]any{}}, []any{map[string]any{}})
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if hasRule(fs, "HT-NETPOL-001") || hasRule(fs, "HT-NETPOL-003") {
		t.Fatalf("explicit ingress+egress should be covered: %+v", fs)
	}
}

func TestNetworkPolicyAnalyzer_NamespaceIsolation(t *testing.T) {
	np := networkPolicy("np", "other", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress", "Egress"}, []any{map[string]any{}}, []any{map[string]any{}})
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if !hasRule(fs, "HT-NETPOL-001") {
		t.Fatalf("policy in other namespace must not cover workload: %+v", fs)
	}
}

func TestNetworkPolicyAnalyzer_EmptyNamespaceSelectorIsResolvedStatically(t *testing.T) {
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress", "Egress"},
		[]any{map[string]any{"from": []any{map[string]any{"namespaceSelector": map[string]any{}}}, "ports": []any{map[string]any{"port": 80}}}},
		[]any{map[string]any{"to": []any{map[string]any{"namespaceSelector": map[string]any{}}}, "ports": []any{map[string]any{"port": 80}}}})
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, err := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(fs, "HT-NETPOL-005") {
		t.Fatalf("empty namespaceSelector matches every namespace and must not be reported unresolved: %+v", fs)
	}
}
