package analyzer

import (
	"context"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

func selectorTestChecks() []findings.CheckResult {
	return []findings.CheckResult{
		{Name: "kubernetes-api-services", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI},
		{Name: "kubernetes-api-pods", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI},
		{Name: "kubernetes-api-endpointslices", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI},
	}
}

func anyLabelMap(in map[string]string) map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func releaseLabels(release string) map[string]string {
	return map[string]string{
		"app.kubernetes.io/managed-by": "Helm",
		"app.kubernetes.io/instance":   release,
	}
}

func releaseAnnotations(release, ns string) map[string]string {
	return map[string]string{
		"meta.helm.sh/release-name":      release,
		"meta.helm.sh/release-namespace": ns,
	}
}

func resourceUIDOf(r manifest.Resource) string {
	meta, _ := r.Raw["metadata"].(map[string]any)
	if meta == nil {
		return ""
	}
	uid, _ := meta["uid"].(string)
	return uid
}

func ownerRefFor(owner manifest.Resource, controller bool) map[string]any {
	return map[string]any{
		"apiVersion": owner.APIVersion,
		"kind":       owner.Kind,
		"name":       owner.Name,
		"uid":        resourceUIDOf(owner),
		"controller": controller,
	}
}

func testService(ns, name string, labels, annotations map[string]string, selector map[string]any) manifest.Resource {
	return manifest.Resource{
		APIVersion: "v1", Kind: "Service", Namespace: ns, Name: name,
		Labels: labels, Annotations: annotations,
		Raw: map[string]any{"metadata": map[string]any{"name": name, "namespace": ns}, "spec": map[string]any{"selector": selector}},
	}
}

func testWorkload(kind, apiVersion, ns, name, uid string, labels, annotations, podLabels map[string]string, owner manifest.Resource) manifest.Resource {
	meta := map[string]any{"name": name, "namespace": ns, "uid": uid}
	if owner.Name != "" {
		meta["ownerReferences"] = []any{ownerRefFor(owner, true)}
	}
	return manifest.Resource{
		APIVersion: apiVersion, Kind: kind, Namespace: ns, Name: name,
		Labels: labels, Annotations: annotations,
		Raw: map[string]any{
			"metadata": meta,
			"spec": map[string]any{
				"template": map[string]any{"metadata": map[string]any{"labels": anyLabelMap(podLabels)}},
			},
		},
	}
}

func testPod(ns, name string, labels map[string]string, ready *bool, owner manifest.Resource, extraOwnerRefs ...map[string]any) manifest.Resource {
	meta := map[string]any{"name": name, "namespace": ns, "uid": ns + "/" + name + "-uid"}
	var refs []any
	if owner.Name != "" {
		refs = append(refs, ownerRefFor(owner, true))
	}
	for _, ref := range extraOwnerRefs {
		refs = append(refs, ref)
	}
	if len(refs) > 0 {
		meta["ownerReferences"] = refs
	}
	var conditions []any
	if ready != nil {
		status := "False"
		if *ready {
			status = "True"
		}
		conditions = []any{map[string]any{"type": "Ready", "status": status}}
	}
	return manifest.Resource{
		APIVersion: "v1", Kind: "Pod", Namespace: ns, Name: name, Labels: labels,
		Raw: map[string]any{"metadata": meta, "status": map[string]any{"conditions": conditions}},
	}
}

func testEndpoint(pod manifest.Resource, conditions map[string]any) map[string]any {
	e := map[string]any{"targetRef": map[string]any{"kind": "Pod", "name": pod.Name, "namespace": pod.Namespace}}
	for k, v := range conditions {
		e[k] = v
	}
	return e
}

func testEndpointSlice(ns, name, service string, endpoints ...map[string]any) manifest.Resource {
	eps := make([]any, 0, len(endpoints))
	for _, e := range endpoints {
		eps = append(eps, e)
	}
	return manifest.Resource{
		APIVersion: "discovery.k8s.io/v1", Kind: "EndpointSlice", Namespace: ns, Name: name,
		Labels: map[string]string{"kubernetes.io/service-name": service},
		Raw:    map[string]any{"metadata": map[string]any{"name": name, "namespace": ns}, "endpoints": eps},
	}
}

func boolPointer(v bool) *bool { return &v }

func hasRuleID(fs []findings.Finding, ruleID string) bool {
	for _, f := range fs {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}

func findingByRule(fs []findings.Finding, ruleID string) (findings.Finding, bool) {
	for _, f := range fs {
		if f.RuleID == ruleID {
			return f, true
		}
	}
	return findings.Finding{}, false
}

func analyzeLive(t *testing.T, in Input) []findings.Finding {
	t.Helper()
	if in.LiveChecks == nil {
		in.LiveChecks = selectorTestChecks()
	}
	fs, checks, err := NewLiveSelectorAnalyzer().Analyze(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 1 || checks[0].Status != findings.CheckCompleted {
		t.Fatalf("unexpected checks: %+v", checks)
	}
	return fs
}

// The audited healthy chart: a Deployment controller creates a ReplicaSet and a
// Pod that inherit the pod-template labels. The Service selects the Pod only, so
// the Deployment/ReplicaSet must not be counted as extra backends.
func TestLiveSelectorHealthyDeploymentChainProducesNoSVC002OrSVC007(t *testing.T) {
	const ns, release, app = "helmtrace-test", "helmtrace-valid", "valid-chart"
	selector := map[string]any{"app": app}

	renderedSvc := testService(ns, "helmtrace-valid", nil, nil, selector)
	renderedDep := testWorkload("Deployment", "apps/v1", ns, "helmtrace-valid-app", "rendered-dep-uid", nil, nil, map[string]string{"app": app}, manifest.Resource{})

	liveSvc := testService(ns, "helmtrace-valid", releaseLabels(release), releaseAnnotations(release, ns), selector)
	liveDep := testWorkload("Deployment", "apps/v1", ns, "helmtrace-valid-app", "dep-uid", releaseLabels(release), releaseAnnotations(release, ns), map[string]string{"app": app}, manifest.Resource{})
	liveRS := testWorkload("ReplicaSet", "apps/v1", ns, "helmtrace-valid-app-549c6d6f7b", "rs-uid", nil, nil, map[string]string{"app": app, "pod-template-hash": "549c6d6f7b"}, liveDep)
	pod := testPod(ns, "helmtrace-valid-app-549c6d6f7b-8w4nj", map[string]string{"app": app, "pod-template-hash": "549c6d6f7b"}, boolPointer(true), liveRS)
	es := testEndpointSlice(ns, "helmtrace-valid-es", "helmtrace-valid", testEndpoint(pod, map[string]any{"ready": true, "serving": true}))

	fs := analyzeLive(t, Input{
		Namespace: ns, ReleaseName: release,
		RenderedInventory: &manifest.Inventory{Resources: []manifest.Resource{renderedSvc, renderedDep}},
		LiveInventory:     &manifest.Inventory{Resources: []manifest.Resource{liveSvc, liveDep, liveRS, pod, es}},
	})
	if hasRuleID(fs, "HT-LIVE-SVC-002") {
		t.Fatalf("controller-created ReplicaSet/Pod must not be reported as unexpected backends: %+v", fs)
	}
	if hasRuleID(fs, "HT-LIVE-SVC-006") || hasRuleID(fs, "HT-LIVE-SVC-007") {
		t.Fatalf("Pod owned by the requested release must not be reported as another/unknown release: %+v", fs)
	}
	if hasRuleID(fs, "HT-LIVE-SVC-004") {
		t.Fatalf("ready Pod and matching ready endpoint must agree: %+v", fs)
	}
}

func TestLiveSelectorUnexpectedPodOwnedByAnotherDeployment(t *testing.T) {
	const ns, release, app = "ns", "rel", "web"
	selector := map[string]any{"app": app}

	renderedSvc := testService(ns, "web", nil, nil, selector)
	renderedDep := testWorkload("Deployment", "apps/v1", ns, "web", "rendered-dep-uid", nil, nil, map[string]string{"app": app}, manifest.Resource{})

	liveSvc := testService(ns, "web", releaseLabels(release), releaseAnnotations(release, ns), selector)
	liveDep := testWorkload("Deployment", "apps/v1", ns, "web", "dep-uid", releaseLabels(release), releaseAnnotations(release, ns), map[string]string{"app": app}, manifest.Resource{})
	otherDep := testWorkload("Deployment", "apps/v1", ns, "intruder", "other-dep-uid", releaseLabels("other"), releaseAnnotations("other", ns), map[string]string{"app": app}, manifest.Resource{})
	otherRS := testWorkload("ReplicaSet", "apps/v1", ns, "intruder-rs", "other-rs-uid", nil, nil, map[string]string{"app": app}, otherDep)
	otherPod := testPod(ns, "intruder-rs-abcde", map[string]string{"app": app}, boolPointer(true), otherRS)

	fs := analyzeLive(t, Input{
		Namespace: ns, ReleaseName: release,
		RenderedInventory: &manifest.Inventory{Resources: []manifest.Resource{renderedSvc, renderedDep}},
		LiveInventory:     &manifest.Inventory{Resources: []manifest.Resource{liveSvc, liveDep, otherDep, otherRS, otherPod}},
	})
	f, ok := findingByRule(fs, "HT-LIVE-SVC-002")
	if !ok {
		t.Fatalf("Pod owned by another Deployment must be reported: %+v", fs)
	}
	// Evidence contract: workload identity uses the same "apiVersion/kind
	// ns/name" reference format as every other manifest reference in findings.
	// The selected Pod, the resolved owner, its full owner chain, and the
	// unexpected-ownership classification are reported as separate fields.
	for _, want := range []string{
		"matchedPods=ns/intruder-rs-abcde",
		"selectedPodOwners=apps/v1/Deployment ns/intruder",
		"unexpectedPodOwners=apps/v1/Deployment ns/intruder",
		"ownerChains=v1 Pod ns/intruder-rs-abcde -> apps/v1/ReplicaSet ns/intruder-rs -> apps/v1/Deployment ns/intruder",
	} {
		if !strings.Contains(f.Evidence, want) {
			t.Fatalf("evidence must contain %q: %s", want, f.Evidence)
		}
	}
	if !hasRuleID(fs, "HT-LIVE-SVC-006") {
		t.Fatalf("Pod owned by another Helm release must still be reported: %+v", fs)
	}
	if hasRuleID(fs, "HT-LIVE-SVC-007") {
		t.Fatalf("resolved foreign ownership must not also be unknown ownership: %+v", fs)
	}
}

func TestLiveSelectorStandalonePodHasNoControllerOwner(t *testing.T) {
	const ns, app = "ns", "web"
	renderedSvc := testService(ns, "web", nil, nil, map[string]any{"app": app})
	renderedDep := testWorkload("Deployment", "apps/v1", ns, "web", "rendered-dep-uid", nil, nil, map[string]string{"app": app}, manifest.Resource{})
	liveSvc := testService(ns, "web", nil, nil, map[string]any{"app": app})
	standalone := testPod(ns, "bare-pod", map[string]string{"app": app}, boolPointer(true), manifest.Resource{})

	fs := analyzeLive(t, Input{
		Namespace:         ns,
		RenderedInventory: &manifest.Inventory{Resources: []manifest.Resource{renderedSvc, renderedDep}},
		LiveInventory:     &manifest.Inventory{Resources: []manifest.Resource{liveSvc, standalone}},
	})
	f, ok := findingByRule(fs, "HT-LIVE-SVC-002")
	if !ok {
		t.Fatalf("standalone Pod that is not part of the rendered workload must be reported: %+v", fs)
	}
	if !strings.Contains(f.Evidence, "v1 Pod ns/bare-pod") {
		t.Fatalf("standalone Pod identity must appear in evidence: %s", f.Evidence)
	}
}

func TestLiveSelectorEndpointSliceReadyNilIsUnknown(t *testing.T) {
	const ns, app = "ns", "web"
	liveSvc := testService(ns, "web", nil, nil, map[string]any{"app": app})
	pod := testPod(ns, "p1", map[string]string{"app": app}, boolPointer(true), manifest.Resource{})
	es := testEndpointSlice(ns, "web-es", "web", testEndpoint(pod, nil)) // no ready condition

	fs := analyzeLive(t, Input{
		Namespace:     ns,
		LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{liveSvc, pod, es}},
	})
	f, ok := findingByRule(fs, "HT-LIVE-SVC-004")
	if !ok {
		t.Fatalf("missing ready condition must make the comparison inconclusive: %+v", fs)
	}
	if f.VerificationStatus != findings.StatusInferred {
		t.Fatalf("unknown readiness must never be confirmed ready: %+v", f)
	}
	if !strings.Contains(f.Evidence, "unknownReadinessBackends=ns/p1") {
		t.Fatalf("unknown readiness must be preserved in evidence: %s", f.Evidence)
	}
}

func TestLiveSelectorEndpointSliceReadyFalseIsNotABackend(t *testing.T) {
	const ns, app = "ns", "web"
	liveSvc := testService(ns, "web", nil, nil, map[string]any{"app": app})
	pod := testPod(ns, "p1", map[string]string{"app": app}, boolPointer(true), manifest.Resource{})
	es := testEndpointSlice(ns, "web-es", "web", testEndpoint(pod, map[string]any{"ready": false}))

	fs := analyzeLive(t, Input{
		Namespace:     ns,
		LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{liveSvc, pod, es}},
	})
	f, ok := findingByRule(fs, "HT-LIVE-SVC-004")
	if !ok {
		t.Fatalf("a ready Pod missing from ready backends must be reported: %+v", fs)
	}
	if !strings.Contains(f.Evidence, "notReadyBackends=ns/p1") {
		t.Fatalf("ready=false must be recorded as not ready: %s", f.Evidence)
	}
	if strings.Contains(f.Evidence, "readyEndpointSliceBackends=ns/p1") {
		t.Fatalf("ready=false must not be counted as a ready backend: %s", f.Evidence)
	}
}

func TestLiveSelectorEndpointSliceTerminatingIsInconclusive(t *testing.T) {
	const ns, app = "ns", "web"
	liveSvc := testService(ns, "web", nil, nil, map[string]any{"app": app})
	pod := testPod(ns, "p1", map[string]string{"app": app}, boolPointer(true), manifest.Resource{})
	es := testEndpointSlice(ns, "web-es", "web", testEndpoint(pod, map[string]any{"ready": true, "terminating": true}))

	fs := analyzeLive(t, Input{
		Namespace:     ns,
		LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{liveSvc, pod, es}},
	})
	f, ok := findingByRule(fs, "HT-LIVE-SVC-004")
	if !ok {
		t.Fatalf("terminating endpoint state must be reported: %+v", fs)
	}
	if f.VerificationStatus != findings.StatusInferred {
		t.Fatalf("a terminating endpoint must not confirm a backend mismatch: %+v", f)
	}
	if !strings.Contains(f.Evidence, "terminatingBackends=ns/p1") {
		t.Fatalf("terminating state must be preserved in evidence: %s", f.Evidence)
	}
}

func TestSelectorSpecsEqualRejectsDifferentExpressionsOfEqualCount(t *testing.T) {
	appIn := map[string]any{"matchExpressions": []any{map[string]any{"key": "app", "operator": "In", "values": []any{"web"}}}}
	tierIn := map[string]any{"matchExpressions": []any{map[string]any{"key": "tier", "operator": "In", "values": []any{"web"}}}}
	if selectorSpecsEqual(appIn, tierIn) {
		t.Fatal("different selector expressions with the same count must not be equivalent")
	}
	same := map[string]any{"matchExpressions": []any{map[string]any{"key": "app", "operator": "In", "values": []any{"web"}}}}
	if !selectorSpecsEqual(appIn, same) {
		t.Fatal("identical selector expressions must be equivalent")
	}
	twoValues := map[string]any{"matchExpressions": []any{map[string]any{"key": "app", "operator": "In", "values": []any{"web", "api"}}}}
	if selectorSpecsEqual(appIn, twoValues) {
		t.Fatal("different expression values must not be equivalent")
	}
}

func TestLiveSelectorOwnerUIDMismatchIsUnknown(t *testing.T) {
	const ns, release, app = "ns", "rel", "web"
	liveSvc := testService(ns, "web", releaseLabels(release), releaseAnnotations(release, ns), map[string]any{"app": app})
	liveDep := testWorkload("Deployment", "apps/v1", ns, "web", "dep-uid", releaseLabels(release), releaseAnnotations(release, ns), map[string]string{"app": app}, manifest.Resource{})
	// The collected ReplicaSet exists under the same name but with another UID.
	staleRS := testWorkload("ReplicaSet", "apps/v1", ns, "web-rs", "new-rs-uid", nil, nil, map[string]string{"app": app}, liveDep)
	staleUIDRef := map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-rs", "uid": "old-rs-uid", "controller": true}
	meta := map[string]any{"name": "reused-pod", "namespace": ns, "uid": "pod-uid", "ownerReferences": []any{staleUIDRef}}
	pod := manifest.Resource{APIVersion: "v1", Kind: "Pod", Namespace: ns, Name: "reused-pod", Labels: map[string]string{"app": app},
		Raw: map[string]any{"metadata": meta, "status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}}}

	fs := analyzeLive(t, Input{
		Namespace: ns, ReleaseName: release,
		LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{liveSvc, liveDep, staleRS, pod}},
	})
	f, ok := findingByRule(fs, "HT-LIVE-SVC-007")
	if !ok {
		t.Fatalf("a stale owner UID must produce unknown ownership: %+v", fs)
	}
	if !strings.Contains(f.Evidence, "owner-chain-unresolved") {
		t.Fatalf("unresolved chain must be named in evidence: %s", f.Evidence)
	}
}

func TestLiveSelectorConflictingPodAndOwnerMetadataIsUnknownNotOtherRelease(t *testing.T) {
	const ns, release, app = "ns", "rel", "web"
	liveSvc := testService(ns, "web", releaseLabels(release), releaseAnnotations(release, ns), map[string]any{"app": app})
	ownerDep := testWorkload("Deployment", "apps/v1", ns, "web", "dep-uid", releaseLabels(release), releaseAnnotations(release, ns), map[string]string{"app": app}, manifest.Resource{})
	podLabels := map[string]string{"app": app, "app.kubernetes.io/managed-by": "Helm", "app.kubernetes.io/instance": "other"}
	pod := testPod(ns, "web-abc", podLabels, boolPointer(true), ownerDep)

	fs := analyzeLive(t, Input{
		Namespace: ns, ReleaseName: release,
		LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{liveSvc, ownerDep, pod}},
	})
	if hasRuleID(fs, "HT-LIVE-SVC-006") {
		t.Fatalf("conflicting metadata must not be presented as confirmed another release: %+v", fs)
	}
	f, ok := findingByRule(fs, "HT-LIVE-SVC-007")
	if !ok {
		t.Fatalf("conflicting metadata must be reported as unknown ownership: %+v", fs)
	}
	if !strings.Contains(f.Evidence, "conflicting-metadata") {
		t.Fatalf("conflict must be explicit in evidence: %s", f.Evidence)
	}
}

func TestLiveSelectorOwnerChainToAnotherReleaseIsSVC006(t *testing.T) {
	const ns, release, app = "ns", "rel", "web"
	liveSvc := testService(ns, "web", releaseLabels(release), releaseAnnotations(release, ns), map[string]any{"app": app})
	otherDep := testWorkload("Deployment", "apps/v1", ns, "web", "dep-uid", releaseLabels("other"), releaseAnnotations("other", ns), map[string]string{"app": app}, manifest.Resource{})
	otherRS := testWorkload("ReplicaSet", "apps/v1", ns, "web-rs", "rs-uid", nil, nil, map[string]string{"app": app}, otherDep)
	pod := testPod(ns, "web-rs-abc", map[string]string{"app": app}, boolPointer(true), otherRS)

	fs := analyzeLive(t, Input{
		Namespace: ns, ReleaseName: release,
		LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{liveSvc, otherDep, otherRS, pod}},
	})
	if !hasRuleID(fs, "HT-LIVE-SVC-006") {
		t.Fatalf("owner metadata for another release must be reported: %+v", fs)
	}
	if hasRuleID(fs, "HT-LIVE-SVC-007") {
		t.Fatalf("confirmed other release must not also be unknown: %+v", fs)
	}
}

func TestLiveSelectorStandalonePodWithMatchingMetadataIsOwned(t *testing.T) {
	const ns, release, app = "ns", "rel", "web"
	liveSvc := testService(ns, "web", releaseLabels(release), releaseAnnotations(release, ns), map[string]any{"app": app})
	pod := testPod(ns, "bare-pod", map[string]string{"app": app, "app.kubernetes.io/managed-by": "Helm", "app.kubernetes.io/instance": release}, boolPointer(true), manifest.Resource{})

	fs := analyzeLive(t, Input{
		Namespace: ns, ReleaseName: release,
		LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{liveSvc, pod}},
	})
	if hasRuleID(fs, "HT-LIVE-SVC-006") || hasRuleID(fs, "HT-LIVE-SVC-007") {
		t.Fatalf("standalone Pod with matching release metadata is owned by the requested release: %+v", fs)
	}
}

func TestLiveSelectorMissingReplicaSetIsUnknownOwnership(t *testing.T) {
	const ns, release, app = "ns", "rel", "web"
	liveSvc := testService(ns, "web", releaseLabels(release), releaseAnnotations(release, ns), map[string]any{"app": app})
	missingRS := manifest.Resource{APIVersion: "apps/v1", Kind: "ReplicaSet", Namespace: ns, Name: "gone-rs", Raw: map[string]any{"metadata": map[string]any{"uid": "gone-rs-uid"}}}
	pod := testPod(ns, "web-abc", map[string]string{"app": app}, boolPointer(true), missingRS)

	fs := analyzeLive(t, Input{
		Namespace: ns, ReleaseName: release,
		LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{liveSvc, pod}},
	})
	f, ok := findingByRule(fs, "HT-LIVE-SVC-007")
	if !ok {
		t.Fatalf("missing owner must produce unknown ownership: %+v", fs)
	}
	if !strings.Contains(f.Evidence, "owner-chain-unresolved") {
		t.Fatalf("missing owner must be explained: %s", f.Evidence)
	}
}

func TestLiveSelectorReplicaSetWithoutCollectedDeploymentIsUnknownOwnership(t *testing.T) {
	const ns, release, app = "ns", "rel", "web"
	liveSvc := testService(ns, "web", releaseLabels(release), releaseAnnotations(release, ns), map[string]any{"app": app})
	rs := testWorkload("ReplicaSet", "apps/v1", ns, "web-rs", "rs-uid", nil, nil, map[string]string{"app": app}, manifest.Resource{})
	pod := testPod(ns, "web-rs-abc", map[string]string{"app": app}, boolPointer(true), rs)

	fs := analyzeLive(t, Input{
		Namespace: ns, ReleaseName: release,
		LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{liveSvc, rs, pod}},
	})
	f, ok := findingByRule(fs, "HT-LIVE-SVC-007")
	if !ok {
		t.Fatalf("owner without release metadata must be unknown, not another release: %+v", fs)
	}
	if hasRuleID(fs, "HT-LIVE-SVC-006") {
		t.Fatalf("missing Deployment metadata must not imply another release: %+v", fs)
	}
	if !strings.Contains(f.Evidence, "no-release-metadata") {
		t.Fatalf("absent release metadata must be named: %s", f.Evidence)
	}
}

func TestLiveSelectorAmbiguousOwnerReferencesIsUnknownOwnership(t *testing.T) {
	const ns, release, app = "ns", "rel", "web"
	liveSvc := testService(ns, "web", releaseLabels(release), releaseAnnotations(release, ns), map[string]any{"app": app})
	refA := map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "rs-a", "uid": "rs-a-uid"}
	refB := map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "rs-b", "uid": "rs-b-uid"}
	pod := testPod(ns, "ambiguous-pod", map[string]string{"app": app}, boolPointer(true), manifest.Resource{}, refA, refB)

	fs := analyzeLive(t, Input{
		Namespace: ns, ReleaseName: release,
		LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{liveSvc, pod}},
	})
	f, ok := findingByRule(fs, "HT-LIVE-SVC-007")
	if !ok {
		t.Fatalf("ambiguous owners must produce unknown ownership: %+v", fs)
	}
	if !strings.Contains(f.Evidence, "ambiguous") {
		t.Fatalf("ambiguity must be explained: %s", f.Evidence)
	}
}
