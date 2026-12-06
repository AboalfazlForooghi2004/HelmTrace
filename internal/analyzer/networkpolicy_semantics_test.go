package analyzer

import (
	"context"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

// --- policyTypes / direction defaulting -------------------------------------

func TestNetworkPolicy_PolicyTypesOmittedWithEgressRulesAddsEgress(t *testing.T) {
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, nil, []any{map[string]any{}}, []any{map[string]any{}})
	delete(np.Raw["spec"].(map[string]any), "policyTypes")
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if hasRule(fs, "HT-NETPOL-003") {
		t.Fatalf("egress rules present => Egress defaults in; no direction gap expected: %+v", fs)
	}
}

func TestNetworkPolicy_PolicyTypesOmittedWithoutEgressRulesEgressGap(t *testing.T) {
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, nil, []any{map[string]any{}}, nil)
	delete(np.Raw["spec"].(map[string]any), "policyTypes")
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	f := findRule(fs, "HT-NETPOL-003")
	if f == nil {
		t.Fatalf("expected egress direction gap: %+v", fs)
	}
	if !strings.Contains(f.Evidence, "direction=Egress") {
		t.Fatalf("expected Egress direction in evidence: %s", f.Evidence)
	}
}

func TestNetworkPolicy_EmptyIngressArrayDeniesAllIngressNotAllowAll(t *testing.T) {
	// ingress: [] => direction declared, zero rules => deny-all, NOT allow-all.
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress", "Egress"}, []any{}, nil)
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if hasRule(fs, "HT-NETPOL-004") {
		t.Fatalf("empty ingress array denies all traffic; must not be reported as allow-all: %+v", fs)
	}
	if hasRule(fs, "HT-NETPOL-003") {
		t.Fatalf("both directions declared; no direction gap expected: %+v", fs)
	}
}

func TestNetworkPolicy_PolicyTypesWithoutRulesDeniesAllDirection(t *testing.T) {
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress", "Egress"}, nil, nil)
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if hasRule(fs, "HT-NETPOL-003") || hasRule(fs, "HT-NETPOL-004") {
		t.Fatalf("declared direction with no rules = deny-all isolation: %+v", fs)
	}
}

// --- allow-all rules ---------------------------------------------------------

func TestNetworkPolicy_EmptyRuleObjectReportedAsAllowAll(t *testing.T) {
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress", "Egress"}, []any{map[string]any{}}, []any{map[string]any{}})
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if !hasRule(fs, "HT-NETPOL-004") {
		t.Fatalf("empty rule {} means allow-all peers/ports; expected HT-NETPOL-004: %+v", fs)
	}
	for _, f := range fs {
		if f.RuleID == "HT-NETPOL-004" && f.Severity != findings.SeverityInfo {
			t.Fatalf("allow-all observation should be informational: %+v", f)
		}
	}
}

func TestNetworkPolicy_RestrictedPeersNotAllowAll(t *testing.T) {
	ingress := []any{map[string]any{"from": []any{map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "client"}}}}, "ports": []any{map[string]any{"port": float64(80)}}}}
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress", "Egress"}, ingress, nil)
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if hasRule(fs, "HT-NETPOL-004") {
		t.Fatalf("restricted peers/ports must not be allow-all: %+v", fs)
	}
}

func TestNetworkPolicy_PeersButNoPortsIsAllowAll(t *testing.T) {
	// from present but empty peer list semantics: API says empty/missing = all sources.
	ingress := []any{map[string]any{"from": []any{}, "ports": []any{}}}
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress", "Egress"}, ingress, nil)
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if !hasRuleDir(fs, "HT-NETPOL-004", directionIngress) {
		t.Fatalf("empty from + empty ports = all sources all ports: %+v", fs)
	}
}

func TestNetworkPolicy_PortsOnlyIsAllowAllSourcesButRestrictedReported(t *testing.T) {
	// A rule with ports but no peers still allows all sources (on those ports only),
	// therefore peers are unrestricted; ports are not. Not an unrestricted direction.
	ingress := []any{map[string]any{"ports": []any{map[string]any{"port": float64(8080)}}}}
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress", "Egress"}, ingress, nil)
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if hasRule(fs, "HT-NETPOL-004") {
		t.Fatalf("ports constrain the rule; must not be treated as fully allow-all: %+v", fs)
	}
}

func TestNetworkPolicy_PeersButNoPortsRuleIsAllowAllPorts(t *testing.T) {
	// peers restricted but no ports => all ports allowed from those peers (documented semantics).
	ingress := []any{map[string]any{"from": []any{map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "client"}}}}}}
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress", "Egress"}, ingress, nil)
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if hasRule(fs, "HT-NETPOL-004") {
		t.Fatalf("peers restricted but ports open is not an unrestricted direction: %+v", fs)
	}
}

// --- peer AND/OR semantics ---------------------------------------------------

func TestNetworkPolicy_PeerNamespaceAndPodSelectorANDSemanticsParse(t *testing.T) {
	ingress := []any{map[string]any{"from": []any{map[string]any{
		"namespaceSelector": map[string]any{"matchLabels": map[string]any{"env": "prod"}},
		"podSelector":       map[string]any{"matchLabels": map[string]any{"role": "client"}},
	}}}}
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress"}, ingress, nil)
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"}), nsResource("prod", map[string]string{"env": "prod"})}}
	fs, checks, err := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 1 || checks[0].Status != findings.CheckCompleted {
		t.Fatalf("checks=%+v", checks)
	}
	// Namespace rendered and matched => no HT-NETPOL-005.
	if hasRule(fs, "HT-NETPOL-005") {
		t.Fatalf("rendered namespace matched by selector; should not be unresolved: %+v", fs)
	}
	// Direction declared with restricted rules => no allow-all.
	if hasRule(fs, "HT-NETPOL-004") {
		t.Fatalf("AND peer is restricted: %+v", fs)
	}
}

func TestNetworkPolicy_UnresolvableNamespaceSelectorReportedNotVerified(t *testing.T) {
	ingress := []any{map[string]any{"from": []any{map[string]any{
		"namespaceSelector": map[string]any{"matchLabels": map[string]any{"env": "prod"}},
	}}}}
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress"}, ingress, nil)
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, err := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if err != nil {
		t.Fatal(err)
	}
	f := findRule(fs, "HT-NETPOL-005")
	if f == nil {
		t.Fatalf("namespaceSelector with no rendered Namespace must be flagged: %+v", fs)
	}
	if f.VerificationStatus != findings.StatusNotVerified {
		t.Fatalf("expected Not Verified: %+v", f)
	}
	if f.VerificationMethod != findings.VerificationStatic {
		t.Fatalf("expected static method: %+v", f)
	}
}

func TestNetworkPolicy_SeparatePeersAreORedNotAllowAllUnlessAllUnrestricted(t *testing.T) {
	ingress := []any{map[string]any{"from": []any{
		map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "a"}}},
		map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "b"}}},
	}}}
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress"}, ingress, nil)
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if hasRule(fs, "HT-NETPOL-004") {
		t.Fatalf("two restricted peers OR-ed still restricts peers: %+v", fs)
	}
}

func TestNetworkPolicy_MixedRestrictedAndUnrestrictedPeerIsAllowAll(t *testing.T) {
	ingress := []any{map[string]any{"from": []any{
		map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "a"}}},
		map[string]any{}, // unrestricted peer in the same OR list
	}}}
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress"}, ingress, nil)
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if !hasRule(fs, "HT-NETPOL-004") {
		t.Fatalf("one unrestricted peer in OR list allows everything: %+v", fs)
	}
}

// --- ipBlock -----------------------------------------------------------------

func TestNetworkPolicy_ValidIPBlockPeerParses(t *testing.T) {
	ingress := []any{map[string]any{"from": []any{map[string]any{"ipBlock": map[string]any{"cidr": "10.0.0.0/8", "except": []any{"10.1.0.0/16"}}}}}}
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress"}, ingress, nil)
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if hasRule(fs, "HT-NETPOL-006") {
		t.Fatalf("valid CIDR/except must not be reported invalid: %+v", fs)
	}
	if hasRule(fs, "HT-NETPOL-004") {
		t.Fatalf("ipBlock restricts peers: %+v", fs)
	}
}

func TestNetworkPolicy_InvalidIPBlockReported(t *testing.T) {
	ingress := []any{map[string]any{"from": []any{map[string]any{"ipBlock": map[string]any{"cidr": "not-a-cidr"}}}}}
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress"}, ingress, nil)
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if !hasRule(fs, "HT-NETPOL-006") {
		t.Fatalf("invalid CIDR must be reported: %+v", fs)
	}
}

func TestNetworkPolicy_InvalidPortReported(t *testing.T) {
	ingress := []any{map[string]any{"ports": []any{map[string]any{"port": float64(99999)}}}}
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress"}, ingress, nil)
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if !hasRule(fs, "HT-NETPOL-006") {
		t.Fatalf("out-of-range port must be reported: %+v", fs)
	}
}

func TestNetworkPolicy_PortRangeAndProtocolAccepted(t *testing.T) {
	// Kubernetes expresses ranges with port + endPort, not a "start-end" string.
	ingress := []any{map[string]any{"ports": []any{
		map[string]any{"port": float64(8000), "endPort": float64(8010), "protocol": "TCP"},
		map[string]any{"port": "53", "protocol": "UDP"},
	}}}
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress"}, ingress, nil)
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if hasRule(fs, "HT-NETPOL-006") {
		t.Fatalf("valid port range/protocol must be accepted: %+v", fs)
	}
}

func TestNetworkPolicy_DashPortRangeReportedInvalid(t *testing.T) {
	// A dash-formatted "8000-8010" is parsed by Kubernetes as a named port and
	// fails IANA service-name validation; it is not a range.
	ingress := []any{map[string]any{"ports": []any{map[string]any{"port": "8000-8010", "protocol": "TCP"}}}}
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress"}, ingress, nil)
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if !hasRule(fs, "HT-NETPOL-006") {
		t.Fatalf("dash-formatted range must be reported invalid: %+v", fs)
	}
}

func TestNetworkPolicy_InvalidProtocolReported(t *testing.T) {
	ingress := []any{map[string]any{"ports": []any{map[string]any{"port": float64(80), "protocol": "GRE"}}}}
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress"}, ingress, nil)
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if !hasRule(fs, "HT-NETPOL-006") {
		t.Fatalf("unsupported protocol must be reported: %+v", fs)
	}
}

// --- multi policy union / namespace scope ------------------------------------

func TestNetworkPolicy_UnionOfRestrictedPolicyAndAllowAll(t *testing.T) {
	restricted := networkPolicy("restricted", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress"}, []any{map[string]any{"from": []any{map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "client"}}}}}}, nil)
	allowAll := networkPolicy("allowall", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress"}, []any{map[string]any{}}, nil)
	inv := &manifest.Inventory{Resources: []manifest.Resource{restricted, allowAll, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	// Union semantics: one allow-all policy makes the direction unrestricted.
	if !hasRule(fs, "HT-NETPOL-004") {
		t.Fatalf("union with allow-all policy => direction unrestricted: %+v", fs)
	}
}

func TestNetworkPolicy_PolicyInOtherNamespaceIgnoredForWorkload(t *testing.T) {
	np := networkPolicy("np", "other", map[string]any{}, []string{"Ingress", "Egress"}, []any{map[string]any{}}, []any{map[string]any{}})
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if !hasRule(fs, "HT-NETPOL-001") {
		t.Fatalf("policy only applies in its own namespace: %+v", fs)
	}
}

func TestNetworkPolicy_AllFindingsStaticAndEvidenceExplainsSemantics(t *testing.T) {
	np := networkPolicy("np", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress"}, []any{map[string]any{}}, nil)
	inv := &manifest.Inventory{Resources: []manifest.Resource{np, deploy("web", "ns", map[string]string{"app": "web"})}}
	fs, _, _ := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if len(fs) == 0 {
		t.Fatal("expected findings")
	}
	for _, f := range fs {
		if f.VerificationMethod != findings.VerificationStatic {
			t.Fatalf("all NetworkPolicy findings must be static: %+v", f)
		}
		if f.Recommendation == "" {
			t.Fatalf("missing recommendation: %+v", f)
		}
		if !strings.Contains(f.Description, "Static") && !strings.Contains(f.Description, "static") && f.Severity != findings.SeverityInfo {
			t.Fatalf("description should state static analysis: %+v", f)
		}
	}
}

func nsResource(name string, lbls map[string]string) manifest.Resource {
	return manifest.Resource{
		APIVersion: "v1", Kind: "Namespace", Name: name, Labels: lbls,
		Source: manifest.SourceRef{TemplatePath: "templates/ns.yaml"},
		Raw:    map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": name, "labels": toAnyMap(lbls)}},
	}
}

func toAnyMap(m map[string]string) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

// hasRuleDir reports whether any finding has the rule and mentions the direction.
func hasRuleDir(fs []findings.Finding, rule, direction string) bool {
	for _, f := range fs {
		if f.RuleID == rule && strings.Contains(f.Evidence, "direction="+direction) {
			return true
		}
	}
	return false
}
