package kubernetes

import (
	"context"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
)

// Owner references must keep the UID and controller flag so Pod -> ReplicaSet ->
// Deployment ownership can be resolved and name reuse can be detected. Both
// fields come from objects already listed; no extra API call is made.
func TestCollectorPreservesOwnerReferenceUIDAndController(t *testing.T) {
	controller := true
	client := fake.NewSimpleClientset(
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "ns", UID: types.UID("dep-uid")}},
		&appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{
			Name: "web-rs", Namespace: "ns", UID: types.UID("rs-uid"),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "Deployment", Name: "web", UID: types.UID("dep-uid"), Controller: &controller,
			}},
		}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Name: "web-rs-abc", Namespace: "ns", UID: types.UID("pod-uid"),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-rs", UID: types.UID("rs-uid"), Controller: &controller,
			}},
		}},
	)
	c := NewCollector(client)
	res, err := c.CollectAll(context.Background(), "ns")
	if err != nil {
		t.Fatal(err)
	}

	var rs, pod map[string]any
	for _, r := range res.AllResources {
		switch r.Kind {
		case "ReplicaSet":
			rs = r.Raw
		case "Pod":
			pod = r.Raw
		}
	}
	if rs == nil || pod == nil {
		t.Fatalf("expected collected ReplicaSet and Pod, got %+v", res.AllResources)
	}

	assertOwner := func(raw map[string]any, wantName, wantUID string) {
		t.Helper()
		meta, _ := raw["metadata"].(map[string]any)
		refs, _ := meta["ownerReferences"].([]any)
		if len(refs) != 1 {
			t.Fatalf("expected one ownerReference, got %+v", meta["ownerReferences"])
		}
		ref, _ := refs[0].(map[string]any)
		if ref["name"] != wantName {
			t.Fatalf("owner name=%v want %s", ref["name"], wantName)
		}
		if ref["uid"] != wantUID {
			t.Fatalf("owner uid=%v want %s", ref["uid"], wantUID)
		}
		if ref["controller"] != true {
			t.Fatalf("controller flag not preserved: %+v", ref)
		}
	}
	assertOwner(rs, "web", "dep-uid")
	assertOwner(pod, "web-rs", "rs-uid")
}

// Readiness is tri-state: an absent ready condition must stay absent so analysis
// treats it as unknown. serving/terminating must be captured when present.
func TestEndpointSliceResourcePreservesConditions(t *testing.T) {
	ready := true
	notReady := false
	serving := true
	terminating := true
	client := fake.NewSimpleClientset(
		&discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{Name: "web-es", Namespace: "ns", Labels: map[string]string{"kubernetes.io/service-name": "web"}},
			Endpoints: []discoveryv1.Endpoint{
				{Addresses: []string{"10.0.0.1"}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Name: "ready-pod", Namespace: "ns"},
					Conditions: discoveryv1.EndpointConditions{Ready: &ready, Serving: &serving}},
				{Addresses: []string{"10.0.0.2"}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Name: "unknown-pod", Namespace: "ns"}},
				{Addresses: []string{"10.0.0.3"}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Name: "not-ready-pod", Namespace: "ns"},
					Conditions: discoveryv1.EndpointConditions{Ready: &notReady}},
				{Addresses: []string{"10.0.0.4"}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Name: "terminating-pod", Namespace: "ns"},
					Conditions: discoveryv1.EndpointConditions{Ready: &notReady, Terminating: &terminating}},
			},
		},
	)
	c := NewCollector(client)
	res, err := c.CollectAll(context.Background(), "ns")
	if err != nil {
		t.Fatal(err)
	}
	var slice map[string]any
	for _, r := range res.AllResources {
		if r.Kind == "EndpointSlice" {
			slice = r.Raw
		}
	}
	if slice == nil {
		t.Fatal("EndpointSlice not collected")
	}
	eps, _ := slice["endpoints"].([]any)
	if len(eps) != 4 {
		t.Fatalf("endpoints=%d", len(eps))
	}

	byName := map[string]map[string]any{}
	for _, e := range eps {
		em, _ := e.(map[string]any)
		tr, _ := em["targetRef"].(map[string]any)
		name, _ := tr["name"].(string)
		byName[name] = em
	}

	if byName["ready-pod"]["ready"] != true {
		t.Fatalf("ready condition lost: %+v", byName["ready-pod"])
	}
	if byName["ready-pod"]["serving"] != true {
		t.Fatalf("serving condition lost: %+v", byName["ready-pod"])
	}
	if _, present := byName["unknown-pod"]["ready"]; present {
		t.Fatalf("absent ready condition must stay absent, got %+v", byName["unknown-pod"])
	}
	if byName["not-ready-pod"]["ready"] != false {
		t.Fatalf("ready=false lost: %+v", byName["not-ready-pod"])
	}
	if byName["terminating-pod"]["terminating"] != true {
		t.Fatalf("terminating condition lost: %+v", byName["terminating-pod"])
	}
}
