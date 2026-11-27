package kubernetes

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/findings"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestCollectorCollectsResources(t *testing.T) {
	client := fake.NewSimpleClientset(
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p1", Namespace: "ns", Labels: map[string]string{"app": "web"}}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "svc", Namespace: "ns"}, Spec: corev1.ServiceSpec{Selector: map[string]string{"app": "web"}}},
		&discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Name: "svc-abc", Namespace: "ns", Labels: map[string]string{"kubernetes.io/service-name": "svc"}}},
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "ns"}},
	)
	c := NewCollector(client)
	res, err := c.Collect(context.Background(), Options{Namespace: "ns"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Inventory == nil || len(res.Inventory.Resources) < 4 {
		t.Fatalf("resources=%d", len(res.Inventory.Resources))
	}
	for _, ck := range res.Checks {
		if ck.Status != findings.CheckCompleted {
			t.Fatalf("unexpected check: %+v", ck)
		}
	}
}

func TestCollectorRBACSkipped(t *testing.T) {
	client := fake.NewSimpleClientset()
	client.PrependReactor("list", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, &forbiddenError{}
	})
	c := NewCollector(client)
	res, err := c.Collect(context.Background(), Options{Namespace: "ns"})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ck := range res.Checks {
		if ck.Name == "kubernetes-api-pods" {
			found = true
			if ck.Status != findings.CheckSkipped {
				t.Fatalf("status=%s", ck.Status)
			}
		}
	}
	if !found {
		t.Fatal("missing pods check")
	}
}

type forbiddenError struct{}

func (f *forbiddenError) Error() string { return "forbidden" }
func (f *forbiddenError) Status() metav1.Status {
	return metav1.Status{Reason: metav1.StatusReasonForbidden, Code: 403}
}

func TestSelectorRawPreservesMatchExpressions(t *testing.T) {
	sel := &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}, MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "tier", Operator: metav1.LabelSelectorOpIn, Values: []string{"frontend", "backend"}}, {Key: "legacy", Operator: metav1.LabelSelectorOpDoesNotExist}}}
	raw := selectorRaw(sel)
	exprs, ok := raw["matchExpressions"].([]any)
	if !ok || len(exprs) != 2 {
		t.Fatalf("raw=%+v", raw)
	}
}

func TestSanitizeErrStatusError(t *testing.T) {
	err := &apierrors.StatusError{ErrStatus: metav1.Status{Reason: metav1.StatusReasonForbidden, Code: 403, Message: "secret token leaked"}}
	got := sanitizeErr(err)
	if strings.Contains(strings.ToLower(got), "token") || strings.Contains(strings.ToLower(got), "secret") {
		t.Fatalf("sanitized error leaked sensitive data: %q", got)
	}
	if !strings.Contains(got, "Forbidden") || !strings.Contains(got, "403") {
		t.Fatalf("unexpected sanitized error: %q", got)
	}
}

func TestSanitizeErrNonStatus(t *testing.T) {
	got := sanitizeErr(fmt.Errorf("GET https://cluster?token=abc"))
	if got != "kubernetes API error: [redacted]" {
		t.Fatalf("unexpected: %q", got)
	}
}
