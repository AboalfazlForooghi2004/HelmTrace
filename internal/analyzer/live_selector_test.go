package analyzer

import (
	"context"
	"testing"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

func TestLiveSelectorAnalyzerEndpointSliceMismatch(t *testing.T) {
	svc := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "web", Labels: map[string]string{}, Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"app": "web"}}}}
	pod := manifest.Resource{APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "p1", Labels: map[string]string{"app": "web"}, Source: manifest.SourceRef{TemplatePath: "kubernetes-api"}, Raw: map[string]any{"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}}}
	es := manifest.Resource{APIVersion: "discovery.k8s.io/v1", Kind: "EndpointSlice", Namespace: "ns", Name: "web-abc", Labels: map[string]string{"kubernetes.io/service-name": "web"}, Source: manifest.SourceRef{TemplatePath: "kubernetes-api"}, Raw: map[string]any{"endpoints": []any{map[string]any{"targetRef": map[string]any{"kind": "Pod", "name": "other", "namespace": "ns"}, "ready": true}}}}
	fs, checks, err := NewLiveSelectorAnalyzer().Analyze(context.Background(), Input{LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{svc, pod, es}}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-services", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-pods", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-endpointslices", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 1 || checks[0].Status != findings.CheckCompleted {
		t.Fatalf("checks=%+v", checks)
	}
	found := false
	for _, f := range fs {
		if f.RuleID == "HT-LIVE-SVC-004" {
			found = true
		}
	}
	if !found {
		t.Fatalf("findings=%+v", fs)
	}
}

func TestLiveSelectorAnalyzerPartialCollectionSkipped(t *testing.T) {
	svc := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"app": "web"}}}}
	fs, checks, err := NewLiveSelectorAnalyzer().Analyze(context.Background(), Input{LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{svc}}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-services", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-pods", Status: findings.CheckFailed, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-endpointslices", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("expected no findings on partial collection, got %+v", fs)
	}
	if len(checks) != 1 || checks[0].Status != findings.CheckSkipped {
		t.Fatalf("checks=%+v", checks)
	}
}

func TestLiveSelectorAnalyzerNotReadyPodNotMismatch(t *testing.T) {
	svc := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"app": "web"}}}}
	pod := manifest.Resource{APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "p1", Labels: map[string]string{"app": "web"}, Raw: map[string]any{"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "False"}}}}}
	es := manifest.Resource{APIVersion: "discovery.k8s.io/v1", Kind: "EndpointSlice", Namespace: "ns", Name: "web-ep", Labels: map[string]string{"kubernetes.io/service-name": "web"}, Raw: map[string]any{"endpoints": []any{}}}
	fs, checks, err := NewLiveSelectorAnalyzer().Analyze(context.Background(), Input{LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{svc, pod, es}}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-services", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-pods", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-endpointslices", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 1 || checks[0].Status != findings.CheckCompleted {
		t.Fatalf("checks=%+v", checks)
	}
	for _, f := range fs {
		if f.RuleID == "HT-LIVE-SVC-004" {
			t.Fatalf("unexpected mismatch for not-ready pod: %+v", fs)
		}
	}
}

func TestLiveSelectorAnalyzerServiceCollectionSkippedFallback(t *testing.T) {
	svc := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"app": "web"}}}}
	pod := manifest.Resource{APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "p1", Labels: map[string]string{"app": "web"}, Raw: map[string]any{"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}}}
	es := manifest.Resource{APIVersion: "discovery.k8s.io/v1", Kind: "EndpointSlice", Namespace: "ns", Name: "web-es", Labels: map[string]string{"kubernetes.io/service-name": "web"}, Raw: map[string]any{"endpoints": []any{map[string]any{"targetRef": map[string]any{"kind": "Pod", "name": "p1", "namespace": "ns"}, "ready": true}}}}
	fs, checks, err := NewLiveSelectorAnalyzer().Analyze(context.Background(), Input{RenderedInventory: &manifest.Inventory{Resources: []manifest.Resource{svc}}, LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{pod, es}}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-services", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-pods", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-endpointslices", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("expected no findings when service collection incomplete, got %+v", fs)
	}
	if len(checks) != 1 || checks[0].Status != findings.CheckSkipped {
		t.Fatalf("checks=%+v", checks)
	}
}

func TestLiveSelectorAnalyzerUnknownReadinessNoConfirmedMismatch(t *testing.T) {
	svc := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"app": "web"}}}}
	pod := manifest.Resource{APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "p1", Labels: map[string]string{"app": "web"}, Raw: map[string]any{}} // Ready nil
	es := manifest.Resource{APIVersion: "discovery.k8s.io/v1", Kind: "EndpointSlice", Namespace: "ns", Name: "web-es", Labels: map[string]string{"kubernetes.io/service-name": "web"}, Raw: map[string]any{"endpoints": []any{map[string]any{"targetRef": map[string]any{"kind": "Pod", "name": "other", "namespace": "ns"}, "ready": true}}}}
	fs, checks, err := NewLiveSelectorAnalyzer().Analyze(context.Background(), Input{LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{svc, pod, es}}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-services", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-pods", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-endpointslices", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 1 || checks[0].Status != findings.CheckCompleted {
		t.Fatalf("checks=%+v", checks)
	}
	for _, f := range fs {
		if f.RuleID == "HT-LIVE-SVC-004" && f.VerificationStatus == findings.StatusConfirmed {
			t.Fatalf("unknown readiness must not cause confirmed mismatch: %+v", fs)
		}
		if f.RuleID == "HT-LIVE-SVC-001" && f.VerificationStatus != findings.StatusInferred {
			t.Fatalf("expected inferred status for unknown readiness: %+v", f)
		}
	}
}

func TestLiveSelectorAnalyzerZeroLiveServicesCompleted(t *testing.T) {
	renderedSvc := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"app": "web"}}}}
	pod := manifest.Resource{APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "p1", Labels: map[string]string{"app": "web"}, Raw: map[string]any{"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}}}
	es := manifest.Resource{APIVersion: "discovery.k8s.io/v1", Kind: "EndpointSlice", Namespace: "ns", Name: "web-es", Labels: map[string]string{"kubernetes.io/service-name": "web"}, Raw: map[string]any{"endpoints": []any{map[string]any{"targetRef": map[string]any{"kind": "Pod", "name": "p1", "namespace": "ns"}, "ready": true}}}}
	fs, checks, err := NewLiveSelectorAnalyzer().Analyze(context.Background(), Input{RenderedInventory: &manifest.Inventory{Resources: []manifest.Resource{renderedSvc}}, LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{pod, es}}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-services", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-pods", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-endpointslices", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 1 || checks[0].Status != findings.CheckCompleted {
		t.Fatalf("checks=%+v", checks)
	}
	if len(fs) != 0 {
		t.Fatalf("expected no live findings when live service collection completed with zero services, got %+v", fs)
	}
}

func TestLiveSelectorAnalyzerRenderedFallbackOnlyWhenServicesIncomplete(t *testing.T) {
	renderedSvc := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"app": "web"}}}}
	pod := manifest.Resource{APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "p1", Labels: map[string]string{"app": "web"}, Raw: map[string]any{"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}}}
	es := manifest.Resource{APIVersion: "discovery.k8s.io/v1", Kind: "EndpointSlice", Namespace: "ns", Name: "web-es", Labels: map[string]string{"kubernetes.io/service-name": "web"}, Raw: map[string]any{"endpoints": []any{map[string]any{"targetRef": map[string]any{"kind": "Pod", "name": "p1", "namespace": "ns"}, "ready": true}}}}
	fs, checks, err := NewLiveSelectorAnalyzer().Analyze(context.Background(), Input{RenderedInventory: &manifest.Inventory{Resources: []manifest.Resource{renderedSvc}}, LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{pod, es}}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-services", Status: findings.CheckFailed, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-pods", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-endpointslices", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("rendered fallback must not produce confirmed live findings when service collection incomplete: %+v", fs)
	}
	if len(checks) != 1 || checks[0].Status != findings.CheckSkipped {
		t.Fatalf("checks=%+v", checks)
	}
}

func TestLiveSelectorAnalyzerUnresolvedEndpointSliceTargetRef(t *testing.T) {
	svc := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"app": "web"}}}}
	pod := manifest.Resource{APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "p1", Labels: map[string]string{"app": "web"}, Raw: map[string]any{"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}}}
	es := manifest.Resource{APIVersion: "discovery.k8s.io/v1", Kind: "EndpointSlice", Namespace: "ns", Name: "web-es", Labels: map[string]string{"kubernetes.io/service-name": "web"}, Raw: map[string]any{"endpoints": []any{map[string]any{"ready": true}}}}
	fs, checks, err := NewLiveSelectorAnalyzer().Analyze(context.Background(), Input{LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{svc, pod, es}}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-services", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-pods", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-endpointslices", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 1 || checks[0].Status != findings.CheckCompleted {
		t.Fatalf("checks=%+v", checks)
	}
	for _, f := range fs {
		if f.RuleID == "HT-LIVE-SVC-004" && f.VerificationStatus == findings.StatusConfirmed {
			t.Fatalf("unresolved targetRef must not cause confirmed HT-LIVE-SVC-004: %+v", fs)
		}
	}
}

func TestLiveSelectorAnalyzerEndpointSliceNonPodTargetUnresolved(t *testing.T) {
	svc := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"app": "web"}}}}
	pod := manifest.Resource{APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "p1", Labels: map[string]string{"app": "web"}, Raw: map[string]any{"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}}}
	es := manifest.Resource{APIVersion: "discovery.k8s.io/v1", Kind: "EndpointSlice", Namespace: "ns", Name: "web-es", Labels: map[string]string{"kubernetes.io/service-name": "web"}, Raw: map[string]any{"endpoints": []any{map[string]any{"targetRef": map[string]any{"kind": "Node", "name": "n1"}, "ready": true}}}}
	fs, _, err := NewLiveSelectorAnalyzer().Analyze(context.Background(), Input{LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{svc, pod, es}}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-services", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-pods", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-endpointslices", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if f.RuleID == "HT-LIVE-SVC-004" && f.VerificationStatus == findings.StatusConfirmed {
			t.Fatalf("non-pod targetRef must not cause confirmed HT-LIVE-SVC-004: %+v", fs)
		}
	}
}

func TestLiveSelectorAnalyzerHTLiveSVC002UnexpectedLiveWorkload(t *testing.T) {
	renderedSvc := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"app": "web"}}}}
	renderedDep := manifest.Resource{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"matchLabels": map[string]any{"app": "web"}}, "template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}}, "spec": map[string]any{"containers": []any{}}}}}}
	liveSvc := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"app": "web"}}}}
	liveDepExpected := manifest.Resource{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"matchLabels": map[string]any{"app": "web"}}, "template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}}, "spec": map[string]any{"containers": []any{}}}}}}
	liveDepUnexpected := manifest.Resource{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns", Name: "other", Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"matchLabels": map[string]any{"app": "web"}}, "template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}}, "spec": map[string]any{"containers": []any{}}}}}}
	livePod := manifest.Resource{APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "p1", Labels: map[string]string{"app": "web"}, Raw: map[string]any{"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}}}
	es := manifest.Resource{APIVersion: "discovery.k8s.io/v1", Kind: "EndpointSlice", Namespace: "ns", Name: "web-es", Labels: map[string]string{"kubernetes.io/service-name": "web"}, Raw: map[string]any{"endpoints": []any{map[string]any{"targetRef": map[string]any{"kind": "Pod", "name": "p1", "namespace": "ns"}, "ready": true}}}}
	fs, _, err := NewLiveSelectorAnalyzer().Analyze(context.Background(), Input{RenderedInventory: &manifest.Inventory{Resources: []manifest.Resource{renderedSvc, renderedDep}}, LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{liveSvc, liveDepExpected, liveDepUnexpected, livePod, es}}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-services", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-pods", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-endpointslices", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range fs {
		if f.RuleID == "HT-LIVE-SVC-002" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected HT-LIVE-SVC-002 for unexpected live workload match, got %+v", fs)
	}
}

func TestLiveSelectorAnalyzerSelectorlessServiceNoSelectorMismatch(t *testing.T) {
	svc := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "manual", Raw: map[string]any{"spec": map[string]any{"ports": []any{map[string]any{"port": 80}}}}}
	pod := manifest.Resource{APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "p1", Labels: map[string]string{"app": "web"}, Raw: map[string]any{"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}}}
	fs, checks, err := NewLiveSelectorAnalyzer().Analyze(context.Background(), Input{LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{svc, pod}}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-services", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-pods", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-endpointslices", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 1 || checks[0].Status != findings.CheckCompleted {
		t.Fatalf("checks=%+v", checks)
	}
	for _, f := range fs {
		if f.RuleID == "HT-LIVE-SVC-001" || f.RuleID == "HT-LIVE-SVC-002" {
			t.Fatalf("selectorless service should not produce selector mismatch: %+v", fs)
		}
	}
}

func TestLiveSelectorAnalyzerRenderedSelectorDifferentFromLive(t *testing.T) {
	renderedSvc := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"app": "web"}}}}
	renderedDep := manifest.Resource{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"matchLabels": map[string]any{"app": "web"}}, "template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}}, "spec": map[string]any{"containers": []any{}}}}}}
	liveSvc := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"app": "other"}}}}
	liveDep := manifest.Resource{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"matchLabels": map[string]any{"app": "web"}}, "template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}}, "spec": map[string]any{"containers": []any{}}}}}}
	livePod := manifest.Resource{APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "p1", Labels: map[string]string{"app": "other"}, Raw: map[string]any{"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}}}
	es := manifest.Resource{APIVersion: "discovery.k8s.io/v1", Kind: "EndpointSlice", Namespace: "ns", Name: "web-es", Labels: map[string]string{"kubernetes.io/service-name": "web"}, Raw: map[string]any{"endpoints": []any{map[string]any{"targetRef": map[string]any{"kind": "Pod", "name": "p1", "namespace": "ns"}, "ready": true}}}}
	fs, _, err := NewLiveSelectorAnalyzer().Analyze(context.Background(), Input{RenderedInventory: &manifest.Inventory{Resources: []manifest.Resource{renderedSvc, renderedDep}}, LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{liveSvc, liveDep, livePod, es}}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-services", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-pods", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-endpointslices", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	// Should not falsely claim rendered expectation matches when live selector differs; drift analyzer covers selector diff.
	for _, f := range fs {
		if f.RuleID == "HT-LIVE-SVC-002" && f.VerificationStatus == findings.StatusConfirmed {
			t.Fatalf("rendered/live selector diff should not be confirmed as rendered expectation match: %+v", fs)
		}
	}
}

func TestLiveSelectorAnalyzerMissingEndpointSliceForMatchedPods(t *testing.T) {
	svc := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"app": "web"}}}}
	pod := manifest.Resource{APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "p1", Labels: map[string]string{"app": "web"}, Raw: map[string]any{"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}}}
	fs, _, err := NewLiveSelectorAnalyzer().Analyze(context.Background(), Input{LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{svc, pod}}, LiveChecks: selectorTestChecks()})
	if err != nil {
		t.Fatal(err)
	}
	f, ok := findingByRule(fs, "HT-LIVE-SVC-003")
	if !ok {
		t.Fatalf("a matched ready Pod without any EndpointSlice must be reported: %+v", fs)
	}
	if f.VerificationStatus != findings.StatusInferred {
		t.Fatalf("missing EndpointSlice can have several causes and must stay inferred: %+v", f)
	}
}

func TestLiveSelectorAnalyzerInvalidSelectorIsInconclusive(t *testing.T) {
	svc := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{
		"matchExpressions": []any{map[string]any{"key": "app", "operator": "UnsupportedOperator", "values": []any{"web"}}},
	}}}}
	pod := manifest.Resource{APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "p1", Labels: map[string]string{"app": "web"}, Raw: map[string]any{"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}}}
	fs, _, err := NewLiveSelectorAnalyzer().Analyze(context.Background(), Input{LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{svc, pod}}, LiveChecks: selectorTestChecks()})
	if err != nil {
		t.Fatal(err)
	}
	f, ok := findingByRule(fs, "HT-LIVE-SVC-005")
	if !ok {
		t.Fatalf("an unsupported selector operator must not yield a definitive match result: %+v", fs)
	}
	if f.VerificationStatus != findings.StatusInferred {
		t.Fatalf("an unsupported selector must remain inferred: %+v", f)
	}
	if hasRuleID(fs, "HT-LIVE-SVC-001") || hasRuleID(fs, "HT-LIVE-SVC-002") || hasRuleID(fs, "HT-LIVE-SVC-003") {
		t.Fatalf("an inconclusive selector must not also produce match findings: %+v", fs)
	}
}

func TestLiveSelectorAnalyzerReleaseIsolationServiceAMatchesPodB(t *testing.T) {
	liveSvcA := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "a-svc", Labels: map[string]string{"app.kubernetes.io/instance": "a", "app.kubernetes.io/managed-by": "Helm"}, Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"app": "shared"}}}}
	podA := manifest.Resource{APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "a-pod", Labels: map[string]string{"app": "shared", "app.kubernetes.io/instance": "a", "app.kubernetes.io/managed-by": "Helm"}, Raw: map[string]any{"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}}}
	podB := manifest.Resource{APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "b-pod", Labels: map[string]string{"app": "shared", "app.kubernetes.io/instance": "b", "app.kubernetes.io/managed-by": "Helm"}, Raw: map[string]any{"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}}}
	esA := manifest.Resource{APIVersion: "discovery.k8s.io/v1", Kind: "EndpointSlice", Namespace: "ns", Name: "a-es", Labels: map[string]string{"kubernetes.io/service-name": "a-svc"}, Raw: map[string]any{"endpoints": []any{map[string]any{"targetRef": map[string]any{"kind": "Pod", "name": "a-pod", "namespace": "ns"}, "ready": true}, map[string]any{"targetRef": map[string]any{"kind": "Pod", "name": "b-pod", "namespace": "ns"}, "ready": true}}}}
	fs, _, err := NewLiveSelectorAnalyzer().Analyze(context.Background(), Input{ReleaseName: "a", LiveAllResources: []manifest.Resource{liveSvcA, podA, podB, esA}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-services", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-pods", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-endpointslices", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range fs {
		if f.RuleID == "HT-LIVE-SVC-006" {
			found = true
			if f.VerificationStatus != findings.StatusInferred {
				t.Fatalf("expected inferred: %+v", f)
			}
		}
	}
	if !found {
		t.Fatalf("expected HT-LIVE-SVC-006, got %+v", fs)
	}
}
