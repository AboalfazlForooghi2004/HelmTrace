package kubernetes

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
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

func TestCollectorReleaseFilterUsesOwnershipMetadata(t *testing.T) {
	client := fake.NewSimpleClientset(
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "ns", Labels: map[string]string{"app.kubernetes.io/instance": "myapp", "app.kubernetes.io/managed-by": "Helm"}}},
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: "ns", Labels: map[string]string{"app.kubernetes.io/instance": "otherapp", "app.kubernetes.io/managed-by": "Helm"}}},
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "myapp-unrelated", Namespace: "ns", Labels: map[string]string{"app": "x"}}}, // name prefix must not count
	)
	c := NewCollector(client)
	res, err := c.Collect(context.Background(), Options{Namespace: "ns", ReleaseName: "myapp"})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res.Inventory.Resources {
		if strings.EqualFold(r.Kind, "Deployment") && r.Name == "other" {
			t.Fatalf("other release resource should be filtered out: %+v", r)
		}
		if strings.EqualFold(r.Kind, "Deployment") && r.Name == "myapp-unrelated" {
			t.Fatalf("name prefix should not grant ownership: %+v", r)
		}
	}
	found := false
	for _, r := range res.Inventory.Resources {
		if strings.EqualFold(r.Kind, "Deployment") && r.Name == "web" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected owned deployment to remain, got %+v", res.Inventory.Resources)
	}
}

func TestCollectorEnrichesSecurityAndRBACFields(t *testing.T) {
	priv := true
	nonRoot := true
	client := fake.NewSimpleClientset(
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "svc", Namespace: "ns"}, Spec: corev1.ServiceSpec{
			Type: corev1.ServiceTypeLoadBalancer, ExternalIPs: []string{"203.0.113.10"}, Selector: map[string]string{"app": "web"},
			Ports: []corev1.ServicePort{{Port: 80, NodePort: 30080}},
		}},
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "ns"}, Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
			HostNetwork: true, ServiceAccountName: "app",
			SecurityContext: &corev1.PodSecurityContext{RunAsNonRoot: &nonRoot},
			InitContainers:  []corev1.Container{{Name: "init", Image: "busybox:1.36"}},
			Volumes:         []corev1.Volume{{Name: "hp", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run"}}}},
			Containers: []corev1.Container{{Name: "app", Image: "nginx:1.27", Env: []corev1.EnvVar{{Name: "DB_PASSWORD", Value: "fixture"}},
				SecurityContext: &corev1.SecurityContext{Privileged: &priv, Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"NET_ADMIN"}}},
				Resources:       corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("100m")}}}},
		}}}},
		&networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "np", Namespace: "ns"}, Spec: networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}}},
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "ns"}},
		&rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "wild", Namespace: "ns"}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}}},
		&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "bind", Namespace: "ns"}, RoleRef: rbacv1.RoleRef{Kind: "Role", Name: "wild"}, Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "app", Namespace: "ns"}}},
	)
	c := NewCollector(client)
	res, err := c.Collect(context.Background(), Options{Namespace: "ns"})
	if err != nil {
		t.Fatal(err)
	}
	byKind := map[string]map[string]any{}
	for _, r := range res.Inventory.Resources {
		byKind[r.Kind+"/"+r.Name] = r.Raw
	}
	svcSpec := byKind["Service/svc"]["spec"].(map[string]any)
	if svcSpec["type"] != "LoadBalancer" {
		t.Fatalf("service type not enriched: %+v", svcSpec)
	}
	if ips, _ := svcSpec["externalIPs"].([]any); len(ips) != 1 {
		t.Fatalf("externalIPs not enriched: %+v", svcSpec)
	}
	if ports := svcSpec["ports"].([]any); ports[0].(map[string]any)["nodePort"] != 30080 {
		t.Fatalf("nodePort not enriched: %+v", svcSpec)
	}
	podSpec := byKind["Deployment/web"]["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	if podSpec["hostNetwork"] != true || podSpec["serviceAccountName"] != "app" {
		t.Fatalf("pod fields not enriched: %+v", podSpec)
	}
	if podSpec["securityContext"].(map[string]any)["runAsNonRoot"] != true {
		t.Fatalf("pod securityContext not enriched: %+v", podSpec)
	}
	if len(podSpec["initContainers"].([]any)) != 1 || len(podSpec["volumes"].([]any)) != 1 {
		t.Fatalf("initContainers/volumes not enriched: %+v", podSpec)
	}
	container := podSpec["containers"].([]any)[0].(map[string]any)
	if container["securityContext"].(map[string]any)["privileged"] != true {
		t.Fatalf("container securityContext not enriched: %+v", container)
	}
	if container["resources"].(map[string]any)["limits"] == nil || container["env"] == nil {
		t.Fatalf("resources/env not enriched: %+v", container)
	}
	if _, ok := byKind["NetworkPolicy/np"]; !ok {
		t.Fatal("network policy not collected")
	}
	if rules, _ := byKind["Role/wild"]["rules"].([]any); len(rules) != 1 {
		t.Fatalf("role rules not collected: %+v", byKind["Role/wild"])
	}
	if roleRef := byKind["RoleBinding/bind"]["roleRef"].(map[string]any); roleRef["name"] != "wild" {
		t.Fatalf("role binding not collected: %+v", byKind["RoleBinding/bind"])
	}
	if _, ok := byKind["ServiceAccount/app"]; !ok {
		t.Fatal("service account not collected")
	}
	checks := map[string]findings.CheckStatus{}
	for _, ck := range res.Checks {
		checks[ck.Name] = ck.Status
	}
	for _, name := range []string{"kubernetes-api-networkpolicies", "kubernetes-api-serviceaccounts", "kubernetes-api-roles", "kubernetes-api-rolebindings"} {
		if checks[name] != findings.CheckCompleted {
			t.Fatalf("check %s status=%s", name, checks[name])
		}
	}
}

func TestCollectorPreservesServiceAccountAutomountAndProjectedTokenMetadata(t *testing.T) {
	automount := false
	expiration := int64(3600)
	client := fake.NewSimpleClientset(
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "ns"}, AutomountServiceAccountToken: &automount},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p1", Namespace: "ns"}, Spec: corev1.PodSpec{
			ServiceAccountName:           "app",
			DeprecatedServiceAccount:     "legacy-app",
			AutomountServiceAccountToken: &automount,
			Containers: []corev1.Container{{
				Name: "app", Image: "nginx",
				VolumeMounts: []corev1.VolumeMount{{Name: "token", MountPath: "/var/run/token", ReadOnly: true}},
			}},
			Volumes: []corev1.Volume{{
				Name: "token",
				VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{{
					ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Audience: "api", ExpirationSeconds: &expiration, Path: "token"},
				}}}},
			}},
		}},
	)
	c := NewCollector(client)
	res, err := c.Collect(context.Background(), Options{Namespace: "ns"})
	if err != nil {
		t.Fatal(err)
	}
	byKind := map[string]manifest.Resource{}
	for _, r := range res.Inventory.Resources {
		byKind[r.Kind+"/"+r.Name] = r
	}
	sa := byKind["ServiceAccount/app"]
	if v, ok := sa.Raw["automountServiceAccountToken"].(bool); !ok || v {
		t.Fatalf("ServiceAccount automount=false not preserved: %+v", sa.Raw)
	}
	pod := byKind["Pod/p1"]
	spec, _ := pod.Raw["spec"].(map[string]any)
	if v, ok := spec["automountServiceAccountToken"].(bool); !ok || v {
		t.Fatalf("Pod automount=false not preserved: %+v", spec)
	}
	if spec["serviceAccountName"] != "app" || spec["serviceAccount"] != "legacy-app" {
		t.Fatalf("service account aliases not preserved: %+v", spec)
	}
	volumes, _ := spec["volumes"].([]any)
	if len(volumes) != 1 {
		t.Fatalf("volumes=%+v", volumes)
	}
	volume, _ := volumes[0].(map[string]any)
	projected, _ := volume["projected"].(map[string]any)
	if projected == nil {
		t.Fatalf("projected token metadata missing: %+v", volume)
	}
	containers, _ := spec["containers"].([]any)
	container, _ := containers[0].(map[string]any)
	mounts, _ := container["volumeMounts"].([]any)
	if len(mounts) != 1 {
		t.Fatalf("volume mounts=%+v", mounts)
	}
	mount, _ := mounts[0].(map[string]any)
	if mount["mountPath"] != "/var/run/token" || mount["readOnly"] != true {
		t.Fatalf("volume mount metadata not preserved: %+v", mount)
	}
}

func TestCollectorPreservesDeploymentReplicas(t *testing.T) {
	replicas := int32(2)
	client := fake.NewSimpleClientset(
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "ns"}, Spec: appsv1.DeploymentSpec{Replicas: &replicas, Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "nginx:1.27"}}}}}},
	)
	c := NewCollector(client)
	res, err := c.Collect(context.Background(), Options{Namespace: "ns"})
	if err != nil {
		t.Fatal(err)
	}
	byKind := map[string]manifest.Resource{}
	for _, r := range res.Inventory.Resources {
		byKind[r.Kind+"/"+r.Name] = r
	}
	spec := byKind["Deployment/web"].Raw["spec"].(map[string]any)
	if spec["replicas"] != 2 {
		t.Fatalf("replicas not preserved: %+v", spec)
	}
}

func TestCollectorCollectsHPA(t *testing.T) {
	client := fake.NewSimpleClientset(
		&autoscalingv2.HorizontalPodAutoscaler{ObjectMeta: metav1.ObjectMeta{Name: "web-hpa", Namespace: "ns"}, Spec: autoscalingv2.HorizontalPodAutoscalerSpec{ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{APIVersion: "apps/v1", Kind: "Deployment", Name: "web"}}},
	)
	c := NewCollector(client)
	res, err := c.CollectAll(context.Background(), "ns")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range res.AllResources {
		if r.Kind == "HorizontalPodAutoscaler" && r.Name == "web-hpa" {
			found = true
			spec, _ := r.Raw["spec"].(map[string]any)
			ref, _ := spec["scaleTargetRef"].(map[string]any)
			if ref["name"] != "web" || ref["kind"] != "Deployment" {
				t.Fatalf("HPA target not preserved: %+v", r.Raw)
			}
		}
	}
	if !found {
		t.Fatalf("HPA not collected: %+v", res.AllResources)
	}
}
