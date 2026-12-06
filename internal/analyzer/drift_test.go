package analyzer

import (
	"context"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

func TestDriftAnalyzerMissingLive(t *testing.T) {
	rendered := &manifest.Inventory{Resources: []manifest.Resource{{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns", Name: "web", Source: manifest.SourceRef{TemplatePath: "templates/deploy.yaml"}, Raw: map[string]any{"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}}, "spec": map[string]any{"containers": []any{map[string]any{"name": "web", "image": "nginx:1.0"}}}}}}}}}
	live := &manifest.Inventory{}
	a := NewDriftAnalyzer()
	fs, checks, err := a.Analyze(context.Background(), Input{RenderedInventory: rendered, LiveInventory: live, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-deployments", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) == 0 || checks[len(checks)-1].Status != findings.CheckCompleted {
		t.Fatalf("checks=%+v", checks)
	}
	if len(fs) != 1 || fs[0].RuleID != "HT-DRIFT-001" {
		t.Fatalf("findings=%+v", fs)
	}
}

func TestDriftAnalyzerDiff(t *testing.T) {
	r := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "web", Source: manifest.SourceRef{TemplatePath: "templates/svc.yaml"}, Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"app": "web"}, "ports": []any{map[string]any{"port": 80, "targetPort": 80}}}}}
	l := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "web", Source: manifest.SourceRef{TemplatePath: "kubernetes-api"}, Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"app": "other"}, "ports": []any{map[string]any{"port": 80, "targetPort": 80}}}}}
	fs, checks, err := NewDriftAnalyzer().Analyze(context.Background(), Input{RenderedInventory: &manifest.Inventory{Resources: []manifest.Resource{r}}, LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{l}}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-services", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].RuleID != "HT-DRIFT-003" {
		t.Fatalf("findings=%+v", fs)
	}
	if len(checks) == 0 || checks[len(checks)-1].Status != findings.CheckCompleted {
		t.Fatalf("checks=%+v", checks)
	}
}

func TestDriftAnalyzerUnsupportedKindNotMissing(t *testing.T) {
	rendered := &manifest.Inventory{Resources: []manifest.Resource{{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy", Namespace: "ns", Name: "np", Raw: map[string]any{}}}}
	live := &manifest.Inventory{}
	fs, checks, err := NewDriftAnalyzer().Analyze(context.Background(), Input{RenderedInventory: rendered, LiveInventory: live, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-pods", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if f.RuleID == "HT-DRIFT-001" {
			t.Fatalf("unexpected missing finding: %+v", fs)
		}
	}
	if len(checks) == 0 || checks[len(checks)-1].Status != findings.CheckSkipped {
		t.Fatalf("checks=%+v", checks)
	}
}

func TestDriftAnalyzerPartialCollectionNoMissing(t *testing.T) {
	rendered := &manifest.Inventory{Resources: []manifest.Resource{{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns", Name: "web", Raw: map[string]any{}}}}
	live := &manifest.Inventory{}
	fs, checks, err := NewDriftAnalyzer().Analyze(context.Background(), Input{RenderedInventory: rendered, LiveInventory: live, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-deployments", Status: findings.CheckFailed, VerificationMethod: findings.VerificationKubernetesAPI, Reason: "timeout"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if f.RuleID == "HT-DRIFT-001" {
			t.Fatalf("unexpected missing finding on failed collection: %+v", fs)
		}
	}
	if len(checks) == 0 || checks[len(checks)-1].Status != findings.CheckSkipped {
		t.Fatalf("checks=%+v", checks)
	}
}

func TestDriftAnalyzerIgnoresControllerGeneratedLiveOnly(t *testing.T) {
	livePod := manifest.Resource{APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "web-abc", Labels: map[string]string{"app": "web"}, Raw: map[string]any{"metadata": map[string]any{"ownerReferences": []any{map[string]any{"kind": "ReplicaSet", "name": "web-rs"}}}}}
	liveRS := manifest.Resource{APIVersion: "apps/v1", Kind: "ReplicaSet", Namespace: "ns", Name: "web-rs", Raw: map[string]any{"metadata": map[string]any{"ownerReferences": []any{map[string]any{"kind": "Deployment", "name": "web"}}}}}
	liveES := manifest.Resource{APIVersion: "discovery.k8s.io/v1", Kind: "EndpointSlice", Namespace: "ns", Name: "web-ep", Labels: map[string]string{"kubernetes.io/service-name": "web"}, Raw: map[string]any{"metadata": map[string]any{"ownerReferences": []any{map[string]any{"kind": "Service", "name": "web"}}}}}
	fs, _, err := NewDriftAnalyzer().Analyze(context.Background(), Input{RenderedInventory: &manifest.Inventory{}, LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{livePod, liveRS, liveES}}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-pods", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-replicasets", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-endpointslices", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if f.RuleID == "HT-DRIFT-002" {
			t.Fatalf("unexpected live-only drift: %+v", fs)
		}
	}
}

func TestDriftAnalyzerStandalonePodNotSuppressed(t *testing.T) {
	livePod := manifest.Resource{APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "standalone", Labels: map[string]string{"app": "x"}, Raw: map[string]any{"metadata": map[string]any{"name": "standalone"}}}
	fs, _, err := NewDriftAnalyzer().Analyze(context.Background(), Input{RenderedInventory: &manifest.Inventory{}, LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{livePod}}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-pods", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range fs {
		if f.RuleID == "HT-DRIFT-002" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected live-only drift for standalone pod, got %+v", fs)
	}
}

func TestDriftAnalyzerOwnedPodSuppressed(t *testing.T) {
	livePod := manifest.Resource{APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "owned", Raw: map[string]any{"metadata": map[string]any{"ownerReferences": []any{map[string]any{"kind": "ReplicaSet", "name": "rs"}}}}}
	fs, _, err := NewDriftAnalyzer().Analyze(context.Background(), Input{RenderedInventory: &manifest.Inventory{}, LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{livePod}}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-pods", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if f.RuleID == "HT-DRIFT-002" {
			t.Fatalf("owned pod should be suppressed: %+v", fs)
		}
	}
}

func TestDriftAnalyzerStandaloneReplicaSetNotSuppressed(t *testing.T) {
	rs := manifest.Resource{APIVersion: "apps/v1", Kind: "ReplicaSet", Namespace: "ns", Name: "standalone-rs", Raw: map[string]any{"metadata": map[string]any{"name": "standalone-rs"}}}
	fs, _, err := NewDriftAnalyzer().Analyze(context.Background(), Input{RenderedInventory: &manifest.Inventory{}, LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{rs}}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-replicasets", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range fs {
		if f.RuleID == "HT-DRIFT-002" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected live-only drift for standalone replicaset, got %+v", fs)
	}
}

func TestDriftKeyAPIVersionIndependentWithinGroup(t *testing.T) {
	r1 := manifest.Resource{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy", Namespace: "ns", Name: "np"}
	r2 := manifest.Resource{APIVersion: "networking.k8s.io/v1beta1", Kind: "NetworkPolicy", Namespace: "ns", Name: "np"}
	if driftKey(r1) != driftKey(r2) {
		t.Fatalf("expected same drift key for same group/kind/ns/name")
	}
	r3 := manifest.Resource{APIVersion: "foo.example/v1", Kind: "NetworkPolicy", Namespace: "ns", Name: "np"}
	if driftKey(r1) == driftKey(r3) {
		t.Fatalf("different API groups must not collide")
	}
	core1 := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "svc"}
	core2 := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "svc"}
	if driftKey(core1) != driftKey(core2) {
		t.Fatalf("core v1 resources should match")
	}
}

func TestDriftAnalyzerMatchedResourceMissingCollectionStatus(t *testing.T) {
	r := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"app": "web"}}}}
	l := manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": map[string]any{"selector": map[string]any{"app": "other"}}}}
	fs, checks, err := NewDriftAnalyzer().Analyze(context.Background(), Input{RenderedInventory: &manifest.Inventory{Resources: []manifest.Resource{r}}, LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{l}}, LiveChecks: []findings.CheckResult{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if f.RuleID == "HT-DRIFT-003" {
			t.Fatalf("must not emit confirmed HT-DRIFT-003 with missing collection status: %+v", fs)
		}
	}
	if len(checks) == 0 || checks[len(checks)-1].Status == findings.CheckCompleted {
		t.Fatalf("analysis must not be completed when collection status missing: %+v", checks)
	}
}

func TestDriftAnalyzerReplicaChartToRelease(t *testing.T) {
	cases := []struct {
		name     string
		rendered any
		live     any
		want     bool
	}{
		{name: "two-vs-one", rendered: 2, live: 1, want: true},
		{name: "one-vs-one", rendered: 1, live: 1, want: false},
		{name: "three-vs-two", rendered: 3, live: 2, want: true},
		{name: "omitted-vs-one", rendered: nil, live: 1, want: false},
		{name: "omitted-vs-two", rendered: nil, live: 2, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			renderedSpec := map[string]any{"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}}, "spec": map[string]any{"containers": []any{map[string]any{"name": "web", "image": "nginx:1.0"}}}}}
			if tc.rendered != nil {
				renderedSpec["replicas"] = tc.rendered
			}
			liveSpec := map[string]any{"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}}, "spec": map[string]any{"containers": []any{map[string]any{"name": "web", "image": "nginx:1.0"}}}}}
			if tc.live != nil {
				liveSpec["replicas"] = tc.live
			}
			r := manifest.Resource{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": renderedSpec}}
			l := manifest.Resource{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": liveSpec}}
			fs, _, err := NewDriftAnalyzer().Analyze(context.Background(), Input{RenderedInventory: &manifest.Inventory{Resources: []manifest.Resource{r}}, LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{l}}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-deployments", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
			if err != nil {
				t.Fatal(err)
			}
			has := false
			for _, f := range fs {
				if f.RuleID == "HT-DRIFT-003" {
					has = true
				}
			}
			if has != tc.want {
				t.Fatalf("want drift=%v got=%v findings=%+v", tc.want, has, fs)
			}
		})
	}
}

func TestDriftAnalyzerReplicaReleaseToLiveHPA(t *testing.T) {
	renderedSpec := map[string]any{"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}}, "spec": map[string]any{"containers": []any{map[string]any{"name": "web", "image": "nginx:1.0"}}}}, "replicas": 1}
	liveSpec := map[string]any{"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}}, "spec": map[string]any{"containers": []any{map[string]any{"name": "web", "image": "nginx:1.0"}}}}, "replicas": 2}
	r := manifest.Resource{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": renderedSpec}}
	l := manifest.Resource{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": liveSpec}}
	hpa := manifest.Resource{APIVersion: "autoscaling/v2", Kind: "HorizontalPodAutoscaler", Namespace: "ns", Name: "web-hpa", Raw: map[string]any{"spec": map[string]any{"scaleTargetRef": map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"}}}}

	t.Run("no-hpa-drift", func(t *testing.T) {
		fs, _, err := NewDriftAnalyzer().Analyze(context.Background(), Input{RenderedInventory: &manifest.Inventory{Resources: []manifest.Resource{r}}, LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{l}}, LiveAllResources: []manifest.Resource{l}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-deployments", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-horizontalpodautoscalers", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
		if err != nil {
			t.Fatal(err)
		}
		has := false
		for _, f := range fs {
			if f.RuleID == "HT-DRIFT-003" {
				has = true
			}
		}
		if !has {
			t.Fatalf("expected replica drift, got %+v", fs)
		}
	})

	t.Run("hpa-suppressed", func(t *testing.T) {
		fs, checks, err := NewDriftAnalyzer().Analyze(context.Background(), Input{RenderedInventory: &manifest.Inventory{Resources: []manifest.Resource{r}}, LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{l}}, LiveAllResources: []manifest.Resource{l, hpa}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-deployments", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-horizontalpodautoscalers", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fs {
			if f.RuleID == "HT-DRIFT-003" {
				t.Fatalf("HPA-managed replica drift should be suppressed: %+v", fs)
			}
		}
		foundExclusion := false
		for _, c := range checks {
			if c.Name == "drift-hpa-replica-exclusion" {
				foundExclusion = true
			}
		}
		if !foundExclusion {
			t.Fatalf("expected HPA exclusion check, got %+v", checks)
		}
	})

	t.Run("hpa-different-target", func(t *testing.T) {
		otherHPA := hpa
		otherHPA.Raw = map[string]any{"spec": map[string]any{"scaleTargetRef": map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "name": "other"}}}
		fs, _, err := NewDriftAnalyzer().Analyze(context.Background(), Input{RenderedInventory: &manifest.Inventory{Resources: []manifest.Resource{r}}, LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{l}}, LiveAllResources: []manifest.Resource{l, otherHPA}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-deployments", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-horizontalpodautoscalers", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
		if err != nil {
			t.Fatal(err)
		}
		has := false
		for _, f := range fs {
			if f.RuleID == "HT-DRIFT-003" {
				has = true
			}
		}
		if !has {
			t.Fatalf("expected replica drift for non-targeted workload, got %+v", fs)
		}
	})

	t.Run("hpa-wrong-api-group", func(t *testing.T) {
		wrongHPA := hpa
		wrongHPA.Raw = map[string]any{"spec": map[string]any{"scaleTargetRef": map[string]any{"apiVersion": "extensions/v1beta1", "kind": "Deployment", "name": "web"}}}
		fs, _, err := NewDriftAnalyzer().Analyze(context.Background(), Input{RenderedInventory: &manifest.Inventory{Resources: []manifest.Resource{r}}, LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{l}}, LiveAllResources: []manifest.Resource{l, wrongHPA}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-deployments", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-horizontalpodautoscalers", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
		if err != nil {
			t.Fatal(err)
		}
		has := false
		for _, f := range fs {
			if f.RuleID == "HT-DRIFT-003" {
				has = true
			}
		}
		if !has {
			t.Fatalf("expected replica drift when HPA api group mismatches, got %+v", fs)
		}
	})
}

func TestDriftAnalyzerReplicaMalformedAndNormalization(t *testing.T) {
	r := manifest.Resource{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": map[string]any{"replicas": "two", "template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}}, "spec": map[string]any{"containers": []any{map[string]any{"name": "web", "image": "nginx:1.0"}}}}}}}
	l := manifest.Resource{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": map[string]any{"replicas": 1, "template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}}, "spec": map[string]any{"containers": []any{map[string]any{"name": "web", "image": "nginx:1.0"}}}}}}}
	fs, _, err := NewDriftAnalyzer().Analyze(context.Background(), Input{RenderedInventory: &manifest.Inventory{Resources: []manifest.Resource{r}}, LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{l}}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-deployments", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	has := false
	for _, f := range fs {
		if f.RuleID == "HT-DRIFT-003" && strings.Contains(f.Evidence, "spec.replicas rendered=two live=1") {
			has = true
		}
	}
	if !has {
		t.Fatalf("expected malformed replica drift evidence, got %+v", fs)
	}
}

func TestDriftAnalyzerReplicaPreservesOtherDriftWithHPA(t *testing.T) {
	renderedSpec := map[string]any{"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}}, "spec": map[string]any{"containers": []any{map[string]any{"name": "web", "image": "nginx:1.0"}}}}, "replicas": 1}
	liveSpec := map[string]any{"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}}, "spec": map[string]any{"containers": []any{map[string]any{"name": "web", "image": "nginx:2.0"}}}}, "replicas": 2}
	r := manifest.Resource{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": renderedSpec}}
	l := manifest.Resource{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "ns", Name: "web", Raw: map[string]any{"spec": liveSpec}}
	hpa := manifest.Resource{APIVersion: "autoscaling/v2", Kind: "HorizontalPodAutoscaler", Namespace: "ns", Name: "web-hpa", Raw: map[string]any{"spec": map[string]any{"scaleTargetRef": map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"}}}}
	fs, _, err := NewDriftAnalyzer().Analyze(context.Background(), Input{RenderedInventory: &manifest.Inventory{Resources: []manifest.Resource{r}}, LiveInventory: &manifest.Inventory{Resources: []manifest.Resource{l}}, LiveAllResources: []manifest.Resource{l, hpa}, LiveChecks: []findings.CheckResult{{Name: "kubernetes-api-deployments", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}, {Name: "kubernetes-api-horizontalpodautoscalers", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI}}})
	if err != nil {
		t.Fatal(err)
	}
	hasImage := false
	hasReplica := false
	for _, f := range fs {
		if f.RuleID == "HT-DRIFT-003" {
			if strings.Contains(f.Evidence, "containers rendered") {
				hasImage = true
			}
			if strings.Contains(f.Evidence, "spec.replicas") {
				hasReplica = true
			}
		}
	}
	if !hasImage {
		t.Fatalf("expected image drift to remain visible, got %+v", fs)
	}
	if hasReplica {
		t.Fatalf("expected replica drift to be suppressed, got %+v", fs)
	}
}
