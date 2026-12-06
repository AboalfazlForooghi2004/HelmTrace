package analyzer

import (
	"context"
	"testing"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

func liveNetpolPod(name, ns string, labels map[string]string) manifest.Resource {
	return manifest.Resource{
		APIVersion: "v1", Kind: "Pod", Namespace: ns, Name: name, Labels: labels,
		Source: manifest.SourceRef{TemplatePath: "kubernetes-api"},
		Raw: map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{
			"name": name, "namespace": ns,
			"ownerReferences": []any{map[string]any{"kind": "ReplicaSet", "name": name + "-xyz"}},
		}},
	}
}

func liveNetpolChecks(netpolStatus findings.CheckStatus) []findings.CheckResult {
	return []findings.CheckResult{
		{Name: "kubernetes-api-pods", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI},
		{Name: "kubernetes-api-networkpolicies", Status: netpolStatus, VerificationMethod: findings.VerificationKubernetesAPI},
	}
}

func liveNetpolInput(pods []manifest.Resource, policies []manifest.Resource, release string, netpolStatus findings.CheckStatus) Input {
	var resources []manifest.Resource
	resources = append(resources, pods...)
	resources = append(resources, policies...)
	return Input{
		Namespace:        "ns",
		ReleaseName:      release,
		LiveInventory:    &manifest.Inventory{Namespace: "ns", Resources: resources},
		LiveAllResources: resources,
		LiveChecks:       liveNetpolChecks(netpolStatus),
	}
}

func liveNamespace(name string, labels map[string]string) manifest.Resource {
	if labels == nil {
		labels = map[string]string{}
	}
	rawLabels := map[string]any{}
	for k, v := range labels {
		rawLabels[k] = v
	}
	return manifest.Resource{
		APIVersion: "v1", Kind: "Namespace", Name: name, Labels: labels,
		Source: manifest.SourceRef{TemplatePath: "kubernetes-api"},
		Raw: map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{
			"name": name, "labels": rawLabels,
		}},
	}
}

func liveNetpolInputWithNamespaces(pods, policies, namespaces []manifest.Resource, nsStatus findings.CheckStatus) Input {
	var resources []manifest.Resource
	resources = append(resources, pods...)
	resources = append(resources, policies...)
	resources = append(resources, namespaces...)
	checks := liveNetpolChecks(findings.CheckCompleted)
	checks = append(checks, findings.CheckResult{Name: "kubernetes-api-namespaces", Status: nsStatus, VerificationMethod: findings.VerificationKubernetesAPI})
	return Input{
		Namespace:        "ns",
		LiveInventory:    &manifest.Inventory{Namespace: "ns", Resources: resources},
		LiveAllResources: resources,
		LiveChecks:       checks,
	}
}

func TestLiveNetworkPolicyAnalyzer_PodWithoutApplicablePolicy(t *testing.T) {
	pod := liveNetpolPod("web-1", "ns", map[string]string{"app": "web"})
	fs, checks, err := NewLiveNetworkPolicyAnalyzer().Analyze(context.Background(), liveNetpolInput([]manifest.Resource{pod}, nil, "", findings.CheckCompleted))
	if err != nil {
		t.Fatal(err)
	}
	f := findRule(fs, "HT-NETPOL-001")
	if f == nil {
		t.Fatalf("expected HT-NETPOL-001, got %+v", fs)
	}
	if f.VerificationMethod != findings.VerificationKubernetesAPI {
		t.Fatalf("live finding must be kubernetes-api verified: %+v", f)
	}
	if f.Resource.Kind != "Pod" || f.Resource.Name != "web-1" {
		t.Fatalf("finding must identify the live Pod: %+v", f.Resource)
	}
	assertCheckStatus(t, checks, "live-networkpolicy-analysis", findings.CheckCompleted)
	assertCheckStatus(t, checks, "live-networkpolicy-enforcement", findings.CheckSkipped)
	for _, c := range checks {
		if c.Name == "live-networkpolicy-enforcement" && c.Status != findings.CheckSkipped {
			t.Fatalf("CNI enforcement must never be claimed from API data: %+v", c)
		}
	}
}

func TestLiveNetworkPolicyAnalyzer_MatchingPolicyCoversPod(t *testing.T) {
	pod := liveNetpolPod("web-1", "ns", map[string]string{"app": "web"})
	np := networkPolicy("web", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress", "Egress"},
		[]any{map[string]any{"from": []any{map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "client"}}}}}},
		[]any{map[string]any{"to": []any{map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "db"}}}}}})
	fs, _, err := NewLiveNetworkPolicyAnalyzer().Analyze(context.Background(), liveNetpolInput([]manifest.Resource{pod}, []manifest.Resource{np}, "", findings.CheckCompleted))
	if err != nil {
		t.Fatal(err)
	}
	if hasRuleDirAny(fs, "HT-NETPOL-001") || hasRuleDirAny(fs, "HT-NETPOL-003") || hasRuleDirAny(fs, "HT-NETPOL-004") {
		t.Fatalf("covered Pod must not produce coverage findings: %+v", fs)
	}
}

func TestLiveNetworkPolicyAnalyzer_SelectorNonMatch(t *testing.T) {
	pod := liveNetpolPod("web-1", "ns", map[string]string{"app": "web"})
	np := networkPolicy("other-app", "ns", map[string]any{"matchLabels": map[string]any{"app": "missing"}}, []string{"Ingress", "Egress"}, []any{map[string]any{}}, []any{map[string]any{}})
	fs, _, err := NewLiveNetworkPolicyAnalyzer().Analyze(context.Background(), liveNetpolInput([]manifest.Resource{pod}, []manifest.Resource{np}, "", findings.CheckCompleted))
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(fs, "HT-NETPOL-001") {
		t.Fatalf("pod must have no applicable policy: %+v", fs)
	}
	if !hasRule(fs, "HT-NETPOL-002") {
		t.Fatalf("policy selecting no live Pods must be reported: %+v", fs)
	}
}

func TestLiveNetworkPolicyAnalyzer_DirectionGapForLivePod(t *testing.T) {
	pod := liveNetpolPod("web-1", "ns", map[string]string{"app": "web"})
	np := networkPolicy("ingress-only", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress"}, []any{map[string]any{}}, nil)
	fs, _, err := NewLiveNetworkPolicyAnalyzer().Analyze(context.Background(), liveNetpolInput([]manifest.Resource{pod}, []manifest.Resource{np}, "", findings.CheckCompleted))
	if err != nil {
		t.Fatal(err)
	}
	if !hasRuleDir(fs, "HT-NETPOL-003", directionEgress) {
		t.Fatalf("expected egress direction gap: %+v", fs)
	}
}

func TestLiveNetworkPolicyAnalyzer_AllowAllIngressForSelectedPod(t *testing.T) {
	pod := liveNetpolPod("web-1", "ns", map[string]string{"app": "web"})
	np := networkPolicy("allow-all", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress"}, []any{map[string]any{}}, nil)
	fs, _, err := NewLiveNetworkPolicyAnalyzer().Analyze(context.Background(), liveNetpolInput([]manifest.Resource{pod}, []manifest.Resource{np}, "", findings.CheckCompleted))
	if err != nil {
		t.Fatal(err)
	}
	if !hasRuleDir(fs, "HT-NETPOL-004", directionIngress) {
		t.Fatalf("an empty ingress rule must be reported as allowing all ingress peers: %+v", fs)
	}
}

func TestLiveNetworkPolicyAnalyzer_InvalidIPBlockReported(t *testing.T) {
	pod := liveNetpolPod("web-1", "ns", map[string]string{"app": "web"})
	ingress := []any{map[string]any{"from": []any{map[string]any{"ipBlock": map[string]any{"cidr": "not-a-cidr"}}}}}
	np := networkPolicy("bad-cidr", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress"}, ingress, nil)
	fs, _, err := NewLiveNetworkPolicyAnalyzer().Analyze(context.Background(), liveNetpolInput([]manifest.Resource{pod}, []manifest.Resource{np}, "", findings.CheckCompleted))
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(fs, "HT-NETPOL-006") {
		t.Fatalf("an invalid live ipBlock CIDR must be reported: %+v", fs)
	}
}

func TestLiveNetworkPolicyAnalyzer_CollectionIncompleteSkipsFindings(t *testing.T) {
	pod := liveNetpolPod("web-1", "ns", map[string]string{"app": "web"})
	fs, checks, err := NewLiveNetworkPolicyAnalyzer().Analyze(context.Background(), liveNetpolInput([]manifest.Resource{pod}, nil, "", findings.CheckSkipped))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("partial NetworkPolicy collection must not produce findings: %+v", fs)
	}
	if len(checks) != 1 || checks[0].Status != findings.CheckSkipped {
		t.Fatalf("checks=%+v", checks)
	}
}

func netpolOwnedPod(name, ns, ownerUID string) manifest.Resource {
	return manifest.Resource{
		APIVersion: "v1", Kind: "Pod", Namespace: ns, Name: name,
		Labels: map[string]string{"app": "web"},
		Source: manifest.SourceRef{TemplatePath: "kubernetes-api"},
		Raw: map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{
			"name": name, "namespace": ns, "uid": name + "-uid",
			"ownerReferences": []any{map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": name + "-rs", "uid": ownerUID, "controller": true}},
		}},
	}
}

func netpolReleaseOwner(name, ns, uid, release string) manifest.Resource {
	return manifest.Resource{
		APIVersion: "apps/v1", Kind: "ReplicaSet", Namespace: ns, Name: name,
		Labels:      map[string]string{"app.kubernetes.io/instance": release, "app.kubernetes.io/managed-by": "Helm"},
		Annotations: map[string]string{"meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": ns},
		Source:      manifest.SourceRef{TemplatePath: "kubernetes-api"},
		Raw: map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "metadata": map[string]any{
			"name": name, "namespace": ns, "uid": uid,
		}},
	}
}

func TestLiveNetworkPolicyAnalyzer_ReleaseScopedPodsUseOwnerOwnership(t *testing.T) {
	otherPod := netpolOwnedPod("other-1", "ns", "other-rs-uid")
	minePod := netpolOwnedPod("mine-1", "ns", "mine-rs-uid")
	otherOwner := netpolReleaseOwner("other-1-rs", "ns", "other-rs-uid", "other")
	mineOwner := netpolReleaseOwner("mine-1-rs", "ns", "mine-rs-uid", "mine")
	fs, _, err := NewLiveNetworkPolicyAnalyzer().Analyze(context.Background(), liveNetpolInput([]manifest.Resource{otherPod, otherOwner, minePod, mineOwner}, nil, "mine", findings.CheckCompleted))
	if err != nil {
		t.Fatal(err)
	}
	var mineFinding, otherFinding *findings.Finding
	for i := range fs {
		if fs[i].RuleID != "HT-NETPOL-001" {
			continue
		}
		switch fs[i].Resource.Name {
		case "mine-1":
			mineFinding = &fs[i]
		case "other-1":
			otherFinding = &fs[i]
		}
	}
	if mineFinding == nil {
		t.Fatalf("Pod owned by the requested release should be evaluated: %+v", fs)
	}
	if otherFinding != nil {
		t.Fatalf("Pod owned by another release must not be reported in release-scoped analysis: %+v", fs)
	}
}

func TestLiveNetworkPolicyAnalyzer_ReleaseScopedPodWithUnresolvedOwnerIsExcluded(t *testing.T) {
	pod := liveNetpolPod("web-1", "ns", map[string]string{
		"app": "web", "app.kubernetes.io/instance": "mine", "app.kubernetes.io/managed-by": "Helm",
	})
	fs, _, err := NewLiveNetworkPolicyAnalyzer().Analyze(context.Background(), liveNetpolInput([]manifest.Resource{pod}, nil, "mine", findings.CheckCompleted))
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(fs, "HT-NETPOL-001") {
		t.Fatalf("Pod whose controller owner was not collected must not be guessed into the release: %+v", fs)
	}
}

func TestLiveNetworkPolicyAnalyzer_EmptyNamespaceSelectorIsResolved(t *testing.T) {
	pod := liveNetpolPod("web-1", "ns", map[string]string{"app": "web"})
	np := networkPolicy("ns-peers", "ns", map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress", "Egress"},
		[]any{map[string]any{"from": []any{map[string]any{"namespaceSelector": map[string]any{}}}}},
		[]any{map[string]any{"to": []any{map[string]any{"namespaceSelector": map[string]any{}}}}})
	fs, _, err := NewLiveNetworkPolicyAnalyzer().Analyze(context.Background(), liveNetpolInput([]manifest.Resource{pod}, []manifest.Resource{np}, "", findings.CheckCompleted))
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(fs, "HT-NETPOL-005") {
		t.Fatalf("empty namespaceSelector matches every namespace and must not be reported unresolved: %+v", fs)
	}
}

func hasRuleDirAny(fs []findings.Finding, rule string) bool {
	for _, f := range fs {
		if f.RuleID == rule {
			return true
		}
	}
	return false
}

func namespaceSelectorPolicy(name, ns string) manifest.Resource {
	return networkPolicy(name, ns, map[string]any{"matchLabels": map[string]any{"app": "web"}}, []string{"Ingress", "Egress"},
		[]any{map[string]any{"from": []any{map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]any{"team": "a"}}}}}},
		[]any{map[string]any{"to": []any{map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]any{"team": "a"}}}}}})
}

func TestLiveNetworkPolicyAnalyzer_ResolvesNamespaceSelectorFromCollectedNamespaces(t *testing.T) {
	pod := liveNetpolPod("web-1", "ns", map[string]string{"app": "web"})
	np := namespaceSelectorPolicy("ns-peers", "ns")
	ns := liveNamespace("team-a", map[string]string{"team": "a"})
	fs, _, err := NewLiveNetworkPolicyAnalyzer().Analyze(context.Background(), liveNetpolInputWithNamespaces([]manifest.Resource{pod}, []manifest.Resource{np}, []manifest.Resource{ns}, findings.CheckCompleted))
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(fs, "HT-NETPOL-005") {
		t.Fatalf("resolved namespaceSelector must not be reported as unresolved: %+v", fs)
	}
}

func TestLiveNetworkPolicyAnalyzer_NamespaceSelectorMatchesNoNamespace(t *testing.T) {
	pod := liveNetpolPod("web-1", "ns", map[string]string{"app": "web"})
	np := namespaceSelectorPolicy("ns-peers", "ns")
	ns := liveNamespace("team-b", map[string]string{"team": "b"})
	fs, _, err := NewLiveNetworkPolicyAnalyzer().Analyze(context.Background(), liveNetpolInputWithNamespaces([]manifest.Resource{pod}, []manifest.Resource{np}, []manifest.Resource{ns}, findings.CheckCompleted))
	if err != nil {
		t.Fatal(err)
	}
	f := findRule(fs, "HT-NETPOL-005")
	if f == nil {
		t.Fatalf("expected HT-NETPOL-005 when namespaceSelector matches no live namespace: %+v", fs)
	}
	if f.VerificationStatus != findings.StatusConfirmed {
		t.Fatalf("resolved no-match must be Confirmed, got %+v", f)
	}
	if !containsStr(f.Evidence, "unmatchedPeers=") || containsStr(f.Evidence, "unresolvedPeers=") {
		t.Fatalf("evidence should describe unmatched peers: %s", f.Evidence)
	}
}

func TestLiveNetworkPolicyAnalyzer_NamespaceDataUnavailableIsNotVerified(t *testing.T) {
	pod := liveNetpolPod("web-1", "ns", map[string]string{"app": "web"})
	np := namespaceSelectorPolicy("ns-peers", "ns")
	fs, _, err := NewLiveNetworkPolicyAnalyzer().Analyze(context.Background(), liveNetpolInputWithNamespaces([]manifest.Resource{pod}, []manifest.Resource{np}, nil, findings.CheckSkipped))
	if err != nil {
		t.Fatal(err)
	}
	f := findRule(fs, "HT-NETPOL-005")
	if f == nil {
		t.Fatalf("expected HT-NETPOL-005 when namespace labels unavailable: %+v", fs)
	}
	if f.VerificationStatus != findings.StatusNotVerified {
		t.Fatalf("unavailable namespace labels must be Not Verified, got %+v", f)
	}
	if !containsStr(f.Evidence, "unresolvedPeers=") {
		t.Fatalf("evidence should describe unresolved peers: %s", f.Evidence)
	}
}
