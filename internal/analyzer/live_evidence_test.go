package analyzer

import (
	"context"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

// liveWorkloadChain builds the live Deployment -> ReplicaSet -> Pod objects that
// the collector would return, so ownership-based correlation can be exercised
// without an API server.
func liveWorkloadChain(deployment, pod, ns string, labels map[string]string, podSpec map[string]any) []manifest.Resource {
	rawLabels := map[string]any{}
	for k, v := range labels {
		rawLabels[k] = v
	}
	if podSpec == nil {
		podSpec = map[string]any{"containers": []any{map[string]any{"name": "app", "image": "nginx:1.25"}}}
	}
	deploymentUID := deployment + "-uid"
	replicaSetUID := deployment + "-rs-uid"
	replicaSetName := deployment + "-rs"

	podRaw := map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{
			"name": pod, "namespace": ns, "uid": pod + "-uid", "labels": rawLabels,
			"ownerReferences": []any{map[string]any{
				"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": replicaSetName, "uid": replicaSetUID, "controller": true,
			}},
		},
		"spec": podSpec,
	}
	replicaSetRaw := map[string]any{
		"apiVersion": "apps/v1", "kind": "ReplicaSet",
		"metadata": map[string]any{
			"name": replicaSetName, "namespace": ns, "uid": replicaSetUID,
			"ownerReferences": []any{map[string]any{
				"apiVersion": "apps/v1", "kind": "Deployment", "name": deployment, "uid": deploymentUID, "controller": true,
			}},
		},
	}
	deploymentRaw := map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{"name": deployment, "namespace": ns, "uid": deploymentUID},
	}
	return []manifest.Resource{
		{APIVersion: "apps/v1", Kind: "Deployment", Namespace: ns, Name: deployment, Raw: deploymentRaw},
		{APIVersion: "apps/v1", Kind: "ReplicaSet", Namespace: ns, Name: replicaSetName, Raw: replicaSetRaw},
		{APIVersion: "v1", Kind: "Pod", Namespace: ns, Name: pod, Labels: labels, Raw: podRaw},
	}
}

func liveServiceAccountResource(name, ns string, automount any) manifest.Resource {
	raw := map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"name": name, "namespace": ns}}
	if automount != nil {
		raw["automountServiceAccountToken"] = automount
	}
	return manifest.Resource{APIVersion: "v1", Kind: "ServiceAccount", Namespace: ns, Name: name, Raw: raw}
}

func TestCorrelateLiveEvidenceEnrichesKubescapeServiceAccountFromLiveObjects(t *testing.T) {
	// The release manifest declares no ServiceAccount, so the static control can
	// only infer the effective automount behavior.
	rendered := deployWithPodSpec("app", "ns", map[string]any{
		"serviceAccountName": "default",
		"containers": []any{map[string]any{
			"name": "app", "image": "nginx:1.25",
			"volumeMounts": []any{
				map[string]any{"name": "kube-api-access-abc", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount", "readOnly": true},
				map[string]any{"name": "explicit-token", "mountPath": "/var/run/explicit-token", "readOnly": true},
			},
		}},
	})
	staticFindings, _, err := NewKubescapeControlAnalyzer().Analyze(context.Background(), Input{
		Namespace: "ns",
		Inventory: &manifest.Inventory{Resources: []manifest.Resource{rendered}},
	})
	if err != nil {
		t.Fatal(err)
	}
	before := findRule(staticFindings, "KS-C-0034")
	if before == nil {
		t.Fatalf("expected static KS-C-0034, got %+v", staticFindings)
	}
	if before.VerificationStatus != findings.StatusInferred {
		t.Fatalf("static control must start Inferred without a ServiceAccount object: %+v", before)
	}
	if !strings.Contains(before.Evidence, "serviceAccountObject=<not in inventory>") {
		t.Fatalf("static evidence must record the missing manifest object: %s", before.Evidence)
	}

	podSpec := map[string]any{
		"serviceAccountName": "default",
		"containers": []any{map[string]any{
			"name": "app", "image": "nginx:1.25",
			"volumeMounts": []any{
				map[string]any{"name": "kube-api-access-abc", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount", "readOnly": true},
				map[string]any{"name": "explicit-token", "mountPath": "/var/run/explicit-token", "readOnly": true},
			},
		}},
		"volumes": []any{
			map[string]any{
				"name": "kube-api-access-abc",
				"projected": map[string]any{"sources": []any{
					map[string]any{"serviceAccountToken": map[string]any{"audience": "https://kubernetes.default.svc", "expirationSeconds": int64(3607), "path": "token"}},
					map[string]any{"configMap": map[string]any{"name": "kube-root-ca.crt", "items": []any{map[string]any{"key": "ca.crt", "path": "ca.crt"}}}},
					map[string]any{"downwardAPI": map[string]any{"items": []any{map[string]any{"path": "namespace", "fieldRef": map[string]any{"fieldPath": "metadata.namespace"}}}}},
				}},
			},
			map[string]any{
				"name": "explicit-token",
				"projected": map[string]any{"sources": []any{
					map[string]any{"serviceAccountToken": map[string]any{"audience": "api", "expirationSeconds": int64(600), "path": "token"}},
				}},
			},
		},
	}
	live := liveWorkloadChain("app", "app-549c6d6f7b-8w4nj", "ns", map[string]string{"app": "app"}, podSpec)
	// The live cluster has the default ServiceAccount, with the field unset.
	live = append(live, liveServiceAccountResource("default", "ns", nil))

	got := CorrelateLiveEvidence(staticFindings, live, "ns")
	f := findRule(got, "KS-C-0034")
	if f == nil {
		t.Fatalf("expected enriched KS-C-0034, got %+v", got)
	}
	if len(got) != len(staticFindings) {
		t.Fatalf("enrichment must not add findings: before=%d after=%d", len(staticFindings), len(got))
	}
	if f.VerificationMethod != findings.VerificationStatic {
		t.Fatalf("manifest evidence must stay attributed to static verification: %+v", f)
	}
	if f.VerificationStatus != findings.StatusConfirmed {
		t.Fatalf("observed live ServiceAccount configuration must confirm the finding: %+v", f)
	}
	for _, want := range []string{
		"serviceAccountObject=<not in inventory>", // manifest evidence preserved
		"liveEvidence[kind=kubernetes-api]",
		"pod=ns/app-549c6d6f7b-8w4nj",
		"serviceAccountObject=present automount=<unset>",
		"effectiveAutomount=true",
		"explicitProjectedTokenVolume=true (volume=explicit-token",
		"automaticProjectedVolume=true (volume=kube-api-access-abc",
	} {
		if !strings.Contains(f.Evidence, want) {
			t.Fatalf("evidence missing %q: %s", want, f.Evidence)
		}
	}
	if strings.Contains(f.Evidence, "explicitProjectedTokenVolume=true (volume=kube-api-access-abc") {
		t.Fatalf("automatically injected kube-api-access volume must not be labeled explicit: %s", f.Evidence)
	}
	if !strings.Contains(f.EvidenceSource.Detail, "live=kubernetes-api") {
		t.Fatalf("live source attribution missing: %+v", f.EvidenceSource)
	}
}

func TestCorrelateLiveEvidenceKeepsInferredWhenLiveServiceAccountMissing(t *testing.T) {
	rendered := deployWithPodSpec("app", "ns", map[string]any{
		"serviceAccountName": "default",
		"containers":         []any{map[string]any{"name": "app", "image": "nginx:1.25"}},
	})
	staticFindings, _, _ := NewKubescapeControlAnalyzer().Analyze(context.Background(), Input{
		Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{rendered}},
	})
	live := liveWorkloadChain("app", "app-1", "ns", map[string]string{"app": "app"}, map[string]any{
		"serviceAccountName": "default",
		"containers":         []any{map[string]any{"name": "app", "image": "nginx:1.25"}},
	})
	got := CorrelateLiveEvidence(staticFindings, live, "ns")
	f := findRule(got, "KS-C-0034")
	if f == nil {
		t.Fatalf("expected KS-C-0034, got %+v", got)
	}
	if f.VerificationStatus != findings.StatusInferred {
		t.Fatalf("missing live ServiceAccount must stay Inferred: %+v", f)
	}
	if !strings.Contains(f.Evidence, "ServiceAccount object was not collected") {
		t.Fatalf("evidence must state the live gap: %s", f.Evidence)
	}
}

func networkPolicyForStaticWorkload(t *testing.T, name string) manifest.Resource {
	t.Helper()
	return networkPolicy(name, "ns", map[string]any{"matchLabels": map[string]any{"app": "app"}}, []string{"Ingress", "Egress"},
		[]any{map[string]any{"from": []any{map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "client"}}}}}},
		[]any{map[string]any{"to": []any{map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "db"}}}}}})
}

func staticNetworkPolicyFindings(t *testing.T, resources []manifest.Resource) []findings.Finding {
	t.Helper()
	fs, _, err := NewNetworkPolicyAnalyzer().Analyze(context.Background(), Input{
		Namespace: "ns", Inventory: &manifest.Inventory{Resources: resources},
	})
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func liveNetworkPolicyFindings(t *testing.T, resources []manifest.Resource) []findings.Finding {
	t.Helper()
	fs, _, err := NewLiveNetworkPolicyAnalyzer().Analyze(context.Background(), Input{
		Namespace: "ns", LiveInventory: &manifest.Inventory{Resources: resources},
		LiveAllResources: resources, LiveChecks: liveNetpolChecks(findings.CheckCompleted),
	})
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestCorrelateLiveEvidenceMergesSameMissingPolicyForWorkload(t *testing.T) {
	rendered := deployWithPodSpec("app", "ns", map[string]any{
		"containers": []any{map[string]any{"name": "app", "image": "nginx:1.25"}},
	})
	static := staticNetworkPolicyFindings(t, []manifest.Resource{rendered})
	live := liveWorkloadChain("app", "app-7d9f-abc", "ns", map[string]string{"app": "app"}, nil)
	liveFindings := liveNetworkPolicyFindings(t, live)

	combined := append(append([]findings.Finding(nil), static...), liveFindings...)
	got := CorrelateLiveEvidence(combined, live, "ns")

	var netpol001 []findings.Finding
	for _, f := range got {
		if f.RuleID == "HT-NETPOL-001" {
			netpol001 = append(netpol001, f)
		}
	}
	if len(netpol001) != 1 {
		t.Fatalf("same missing policy must correlate into one finding, got %d: %+v", len(netpol001), netpol001)
	}
	f := netpol001[0]
	if f.VerificationMethod != findings.VerificationStatic {
		t.Fatalf("the merged finding keeps the static verification attribution: %+v", f)
	}
	if f.Resource.Kind != "Deployment" || f.Resource.Name != "app" {
		t.Fatalf("merged finding must identify the workload: %+v", f.Resource)
	}
	for _, want := range []string{"workload=", "liveEvidence[kind=kubernetes-api", "pod=v1/Pod ns/app-7d9f-abc"} {
		if !strings.Contains(f.Evidence, want) {
			t.Fatalf("merged evidence missing %q: %s", want, f.Evidence)
		}
	}
	if !strings.Contains(f.EvidenceSource.Detail, "live=kubernetes-api pod=ns/app-7d9f-abc") {
		t.Fatalf("merged finding must attribute the live source: %+v", f.EvidenceSource)
	}
}

func TestCorrelateLiveEvidenceKeepsStaticWhenLivePolicyExists(t *testing.T) {
	rendered := deployWithPodSpec("app", "ns", map[string]any{
		"containers": []any{map[string]any{"name": "app", "image": "nginx:1.25"}},
	})
	static := staticNetworkPolicyFindings(t, []manifest.Resource{rendered})
	live := liveWorkloadChain("app", "app-1", "ns", map[string]string{"app": "app"}, nil)
	live = append(live, networkPolicyForStaticWorkload(t, "web"))
	liveFindings := liveNetworkPolicyFindings(t, live)

	got := CorrelateLiveEvidence(append(append([]findings.Finding(nil), static...), liveFindings...), live, "ns")
	count := 0
	for _, f := range got {
		if f.RuleID == "HT-NETPOL-001" {
			count++
			if f.VerificationMethod != findings.VerificationStatic {
				t.Fatalf("chart-missing/live-present must keep the static finding: %+v", f)
			}
			if !strings.Contains(f.Title, "rendered") {
				t.Fatalf("static finding title must stay recognizable: %q", f.Title)
			}
		}
	}
	if count != 1 {
		t.Fatalf("expected only the static missing-policy finding, got %d: %+v", count, got)
	}
}

func TestCorrelateLiveEvidenceKeepsLiveWhenStaticPolicyExists(t *testing.T) {
	rendered := deployWithPodSpec("app", "ns", map[string]any{
		"containers": []any{map[string]any{"name": "app", "image": "nginx:1.25"}},
	})
	static := staticNetworkPolicyFindings(t, []manifest.Resource{rendered, networkPolicyForStaticWorkload(t, "web")})
	live := liveWorkloadChain("app", "app-1", "ns", map[string]string{"app": "app"}, nil)
	liveFindings := liveNetworkPolicyFindings(t, live)

	got := CorrelateLiveEvidence(append(append([]findings.Finding(nil), static...), liveFindings...), live, "ns")
	count := 0
	for _, f := range got {
		if f.RuleID == "HT-NETPOL-001" {
			count++
			if f.VerificationMethod != findings.VerificationKubernetesAPI {
				t.Fatalf("chart-present/live-missing must keep the live finding: %+v", f)
			}
			if f.Resource.Kind != "Pod" {
				t.Fatalf("live finding must identify the live Pod: %+v", f.Resource)
			}
		}
	}
	if count != 1 {
		t.Fatalf("expected only the live missing-policy finding, got %d: %+v", count, got)
	}
}

func TestCorrelateLiveEvidenceKeepsLiveOnlyWorkload(t *testing.T) {
	live := liveWorkloadChain("orphan", "orphan-1", "ns", map[string]string{"app": "orphan"}, nil)
	liveFindings := liveNetworkPolicyFindings(t, live)
	if len(liveFindings) == 0 {
		t.Fatal("expected live missing-policy finding")
	}
	got := CorrelateLiveEvidence(liveFindings, live, "ns")
	if len(got) != len(liveFindings) {
		t.Fatalf("live-only workload must not be correlated away: before=%d after=%d", len(liveFindings), len(got))
	}
	if got[0].VerificationMethod != findings.VerificationKubernetesAPI {
		t.Fatalf("live-only finding must stay live-verified: %+v", got[0])
	}
}

func TestCorrelateLiveEvidenceKeepsDistinctWorkloadsSeparate(t *testing.T) {
	static := staticNetworkPolicyFindings(t, []manifest.Resource{
		deployWithPodSpec("app-a", "ns", map[string]any{"containers": []any{map[string]any{"name": "app", "image": "nginx:1.25"}}}),
		deployWithPodSpec("app-b", "ns", map[string]any{"containers": []any{map[string]any{"name": "app", "image": "nginx:1.25"}}}),
	})
	var live []manifest.Resource
	live = append(live, liveWorkloadChain("app-a", "app-a-1", "ns", map[string]string{"app": "app-a"}, nil)...)
	live = append(live, liveWorkloadChain("app-b", "app-b-1", "ns", map[string]string{"app": "app-b"}, nil)...)
	liveFindings := liveNetworkPolicyFindings(t, live)

	got := CorrelateLiveEvidence(append(append([]findings.Finding(nil), static...), liveFindings...), live, "ns")
	var netpol001 []findings.Finding
	for _, f := range got {
		if f.RuleID == "HT-NETPOL-001" {
			netpol001 = append(netpol001, f)
		}
	}
	if len(netpol001) != 2 {
		t.Fatalf("distinct workloads must keep independent findings, got %d: %+v", len(netpol001), netpol001)
	}
	for _, f := range netpol001 {
		switch f.Resource.Name {
		case "app-a":
			if !strings.Contains(f.Evidence, "pod=v1/Pod ns/app-a-1") || strings.Contains(f.Evidence, "app-b-1") {
				t.Fatalf("app-a finding leaked the other workload: %s", f.Evidence)
			}
		case "app-b":
			if !strings.Contains(f.Evidence, "pod=v1/Pod ns/app-b-1") || strings.Contains(f.Evidence, "app-a-1") {
				t.Fatalf("app-b finding leaked the other workload: %s", f.Evidence)
			}
		default:
			t.Fatalf("unexpected workload: %+v", f.Resource)
		}
	}
}
