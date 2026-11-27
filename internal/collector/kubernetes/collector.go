package kubernetes

import (
	"context"
	"fmt"
	"strings"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Options configures live collection.
type Options struct {
	Namespace string
}

// Result contains collected live resources and check statuses.
type Result struct {
	Inventory *manifest.Inventory
	Checks    []findings.CheckResult
}

// Collector fetches live Kubernetes resources read-only.
type Collector struct {
	client kubernetes.Interface
}

// NewCollector creates a collector from a Kubernetes client interface.
func NewCollector(client kubernetes.Interface) *Collector {
	return &Collector{client: client}
}

func (c *Collector) Collect(ctx context.Context, opts Options) (*Result, error) {
	if c.client == nil {
		return nil, fmt.Errorf("kubernetes client is nil")
	}
	ns := strings.TrimSpace(opts.Namespace)
	if ns == "" {
		ns = "default"
	}
	inv := &manifest.Inventory{Namespace: ns}
	res := &Result{Inventory: inv}

	type fetch struct {
		name string
		fn   func(context.Context, string) ([]manifest.Resource, error)
	}
	fetches := []fetch{
		{name: "pods", fn: c.collectPods},
		{name: "services", fn: c.collectServices},
		{name: "endpointslices", fn: c.collectEndpointSlices},
		{name: "deployments", fn: c.collectDeployments},
		{name: "statefulsets", fn: c.collectStatefulSets},
		{name: "daemonsets", fn: c.collectDaemonSets},
		{name: "replicasets", fn: c.collectReplicaSets},
		{name: "jobs", fn: c.collectJobs},
		{name: "cronjobs", fn: c.collectCronJobs},
	}
	for _, f := range fetches {
		items, err := f.fn(ctx, ns)
		if err != nil {
			status, reason := classifyAPIError(err)
			res.Checks = append(res.Checks, findings.CheckResult{
				Name: "kubernetes-api-" + f.name, Status: status, VerificationMethod: findings.VerificationKubernetesAPI,
				Reason: reason, Error: sanitizeErr(err),
			})
			continue
		}
		inv.Resources = append(inv.Resources, items...)
		res.Checks = append(res.Checks, findings.CheckResult{
			Name: "kubernetes-api-" + f.name, Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI,
			Reason: fmt.Sprintf("collected %d %s", len(items), f.name),
		})
	}
	return res, nil
}

func classifyAPIError(err error) (findings.CheckStatus, string) {
	switch {
	case apierrors.IsForbidden(err):
		return findings.CheckSkipped, "access denied by RBAC; live verification not performed"
	case apierrors.IsUnauthorized(err):
		return findings.CheckSkipped, "authentication failed; live verification not performed"
	case apierrors.IsNotFound(err):
		return findings.CheckSkipped, "resource not found; live verification not performed"
	case apierrors.IsTimeout(err) || apierrors.IsServerTimeout(err):
		return findings.CheckFailed, "kubernetes API request timed out"
	case apierrors.IsTooManyRequests(err):
		return findings.CheckFailed, "kubernetes API rate limited request"
	case apierrors.IsServiceUnavailable(err):
		return findings.CheckFailed, "kubernetes API service unavailable"
	case apierrors.IsBadRequest(err):
		return findings.CheckFailed, "kubernetes API rejected request"
	case apierrors.IsConflict(err):
		return findings.CheckFailed, "kubernetes API conflict"
	default:
		return findings.CheckFailed, "kubernetes API request failed"
	}
}

func sanitizeErr(err error) string {
	if err == nil {
		return ""
	}
	if se, ok := err.(*apierrors.StatusError); ok {
		reason := string(se.ErrStatus.Reason)
		code := se.ErrStatus.Code
		if reason == "" {
			reason = "Unknown"
		}
		return fmt.Sprintf("kubernetes API error: reason=%s code=%d", reason, code)
	}
	// Do not expose raw non-StatusError messages; they may contain sensitive request/response details.
	return "kubernetes API error: [redacted]"
}

func (c *Collector) collectPods(ctx context.Context, ns string) ([]manifest.Resource, error) {
	list, err := c.client.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]manifest.Resource, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, podResource(&list.Items[i]))
	}
	return out, nil
}

func (c *Collector) collectServices(ctx context.Context, ns string) ([]manifest.Resource, error) {
	list, err := c.client.CoreV1().Services(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]manifest.Resource, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, serviceResource(&list.Items[i]))
	}
	return out, nil
}

func (c *Collector) collectEndpointSlices(ctx context.Context, ns string) ([]manifest.Resource, error) {
	list, err := c.client.DiscoveryV1().EndpointSlices(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]manifest.Resource, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, endpointSliceResource(&list.Items[i]))
	}
	return out, nil
}

func (c *Collector) collectDeployments(ctx context.Context, ns string) ([]manifest.Resource, error) {
	list, err := c.client.AppsV1().Deployments(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]manifest.Resource, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, deploymentResource(&list.Items[i]))
	}
	return out, nil
}

func (c *Collector) collectStatefulSets(ctx context.Context, ns string) ([]manifest.Resource, error) {
	list, err := c.client.AppsV1().StatefulSets(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]manifest.Resource, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, statefulSetResource(&list.Items[i]))
	}
	return out, nil
}

func (c *Collector) collectDaemonSets(ctx context.Context, ns string) ([]manifest.Resource, error) {
	list, err := c.client.AppsV1().DaemonSets(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]manifest.Resource, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, daemonSetResource(&list.Items[i]))
	}
	return out, nil
}

func (c *Collector) collectReplicaSets(ctx context.Context, ns string) ([]manifest.Resource, error) {
	list, err := c.client.AppsV1().ReplicaSets(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]manifest.Resource, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, replicaSetResource(&list.Items[i]))
	}
	return out, nil
}

func (c *Collector) collectJobs(ctx context.Context, ns string) ([]manifest.Resource, error) {
	list, err := c.client.BatchV1().Jobs(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]manifest.Resource, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, jobResource(&list.Items[i]))
	}
	return out, nil
}

func (c *Collector) collectCronJobs(ctx context.Context, ns string) ([]manifest.Resource, error) {
	list, err := c.client.BatchV1().CronJobs(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]manifest.Resource, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, cronJobResource(&list.Items[i]))
	}
	return out, nil
}

func baseResource(apiVersion, kind, ns, name string, labels, annotations map[string]string, raw map[string]any) manifest.Resource {
	return manifest.Resource{
		APIVersion: apiVersion, Kind: kind, Namespace: ns, Name: name,
		Labels: labels, Annotations: annotations,
		Source: manifest.SourceRef{TemplatePath: "kubernetes-api"},
		Raw:    raw,
	}
}

func metaRaw(m metav1.ObjectMeta) map[string]any {
	raw := map[string]any{"name": m.Name, "namespace": m.Namespace}
	if len(m.Labels) > 0 {
		raw["labels"] = stringAnyMap(m.Labels)
	}
	if len(m.Annotations) > 0 {
		raw["annotations"] = stringAnyMap(m.Annotations)
	}
	if len(m.OwnerReferences) > 0 {
		refs := make([]any, 0, len(m.OwnerReferences))
		for _, ref := range m.OwnerReferences {
			refs = append(refs, map[string]any{"apiVersion": ref.APIVersion, "kind": ref.Kind, "name": ref.Name})
		}
		raw["ownerReferences"] = refs
	}
	return raw
}
func stringAnyMap(in map[string]string) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func podResource(p *corev1.Pod) manifest.Resource {
	conds := []any{}
	for _, c := range p.Status.Conditions {
		conds = append(conds, map[string]any{"type": string(c.Type), "status": string(c.Status)})
	}
	raw := map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": metaRaw(p.ObjectMeta), "spec": podSpecRaw(p.Spec), "status": map[string]any{"conditions": conds}}
	return baseResource("v1", "Pod", p.Namespace, p.Name, p.Labels, p.Annotations, raw)
}

func serviceResource(s *corev1.Service) manifest.Resource {
	ports := []any{}
	for _, p := range s.Spec.Ports {
		pm := map[string]any{"port": int(p.Port), "protocol": string(p.Protocol)}
		if p.Name != "" {
			pm["name"] = p.Name
		}
		if p.TargetPort.String() != "" {
			pm["targetPort"] = p.TargetPort.String()
		}
		if p.TargetPort.IntVal != 0 {
			pm["targetPort"] = int(p.TargetPort.IntVal)
		}
		ports = append(ports, pm)
	}
	spec := map[string]any{"selector": stringAnyMap(s.Spec.Selector), "ports": ports}
	raw := map[string]any{"apiVersion": "v1", "kind": "Service", "metadata": metaRaw(s.ObjectMeta), "spec": spec}
	return baseResource("v1", "Service", s.Namespace, s.Name, s.Labels, s.Annotations, raw)
}

func endpointSliceResource(es *discoveryv1.EndpointSlice) manifest.Resource {
	eps := []any{}
	for _, e := range es.Endpoints {
		ep := map[string]any{"addresses": toAnySlice(e.Addresses)}
		if e.TargetRef != nil {
			ep["targetRef"] = map[string]any{"kind": e.TargetRef.Kind, "name": e.TargetRef.Name, "namespace": e.TargetRef.Namespace}
		}
		if e.Conditions.Ready != nil {
			ep["ready"] = *e.Conditions.Ready
		}
		eps = append(eps, ep)
	}
	ports := []any{}
	for _, p := range es.Ports {
		pm := map[string]any{}
		if p.Port != nil {
			pm["port"] = int(*p.Port)
		}
		if p.Protocol != nil {
			pm["protocol"] = string(*p.Protocol)
		}
		if p.Name != nil {
			pm["name"] = *p.Name
		}
		ports = append(ports, pm)
	}
	raw := map[string]any{"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "metadata": metaRaw(es.ObjectMeta), "endpoints": eps, "ports": ports}
	return baseResource("discovery.k8s.io/v1", "EndpointSlice", es.Namespace, es.Name, es.Labels, es.Annotations, raw)
}

func toAnySlice(in []string) []any {
	out := make([]any, 0, len(in))
	for _, v := range in {
		out = append(out, v)
	}
	return out
}

func podSpecRaw(spec corev1.PodSpec) map[string]any {
	containers := []any{}
	for _, c := range spec.Containers {
		containers = append(containers, containerRaw(c))
	}
	raw := map[string]any{"containers": containers}
	if spec.HostNetwork {
		raw["hostNetwork"] = true
	}
	if spec.HostPID {
		raw["hostPID"] = true
	}
	if spec.HostIPC {
		raw["hostIPC"] = true
	}
	return raw
}

func containerRaw(c corev1.Container) map[string]any {
	m := map[string]any{"name": c.Name, "image": c.Image}
	ports := []any{}
	for _, p := range c.Ports {
		pm := map[string]any{"containerPort": int(p.ContainerPort)}
		if p.Name != "" {
			pm["name"] = p.Name
		}
		if p.Protocol != "" {
			pm["protocol"] = string(p.Protocol)
		}
		ports = append(ports, pm)
	}
	if len(ports) > 0 {
		m["ports"] = ports
	}
	return m
}

func deploymentResource(d *appsv1.Deployment) manifest.Resource {
	raw := map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": metaRaw(d.ObjectMeta),
		"spec": map[string]any{"selector": selectorRaw(d.Spec.Selector), "template": podTemplateRaw(d.Spec.Template)}}
	return baseResource("apps/v1", "Deployment", d.Namespace, d.Name, d.Labels, d.Annotations, raw)
}
func statefulSetResource(s *appsv1.StatefulSet) manifest.Resource {
	raw := map[string]any{"apiVersion": "apps/v1", "kind": "StatefulSet", "metadata": metaRaw(s.ObjectMeta),
		"spec": map[string]any{"selector": selectorRaw(s.Spec.Selector), "template": podTemplateRaw(s.Spec.Template)}}
	return baseResource("apps/v1", "StatefulSet", s.Namespace, s.Name, s.Labels, s.Annotations, raw)
}
func daemonSetResource(d *appsv1.DaemonSet) manifest.Resource {
	raw := map[string]any{"apiVersion": "apps/v1", "kind": "DaemonSet", "metadata": metaRaw(d.ObjectMeta),
		"spec": map[string]any{"selector": selectorRaw(d.Spec.Selector), "template": podTemplateRaw(d.Spec.Template)}}
	return baseResource("apps/v1", "DaemonSet", d.Namespace, d.Name, d.Labels, d.Annotations, raw)
}
func replicaSetResource(r *appsv1.ReplicaSet) manifest.Resource {
	raw := map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "metadata": metaRaw(r.ObjectMeta),
		"spec": map[string]any{"selector": selectorRaw(r.Spec.Selector), "template": podTemplateRaw(r.Spec.Template)}}
	return baseResource("apps/v1", "ReplicaSet", r.Namespace, r.Name, r.Labels, r.Annotations, raw)
}
func jobResource(j *batchv1.Job) manifest.Resource {
	raw := map[string]any{"apiVersion": "batch/v1", "kind": "Job", "metadata": metaRaw(j.ObjectMeta),
		"spec": map[string]any{"template": podTemplateRaw(j.Spec.Template)}}
	return baseResource("batch/v1", "Job", j.Namespace, j.Name, j.Labels, j.Annotations, raw)
}
func cronJobResource(cj *batchv1.CronJob) manifest.Resource {
	raw := map[string]any{"apiVersion": "batch/v1", "kind": "CronJob", "metadata": metaRaw(cj.ObjectMeta),
		"spec": map[string]any{"jobTemplate": map[string]any{"spec": map[string]any{"template": podTemplateRaw(cj.Spec.JobTemplate.Spec.Template)}}}}
	return baseResource("batch/v1", "CronJob", cj.Namespace, cj.Name, cj.Labels, cj.Annotations, raw)
}

func selectorRaw(sel *metav1.LabelSelector) map[string]any {
	if sel == nil {
		return map[string]any{}
	}
	out := map[string]any{}
	if len(sel.MatchLabels) > 0 {
		out["matchLabels"] = stringAnyMap(sel.MatchLabels)
	}
	if len(sel.MatchExpressions) > 0 {
		exprs := make([]any, 0, len(sel.MatchExpressions))
		for _, e := range sel.MatchExpressions {
			em := map[string]any{"key": e.Key, "operator": string(e.Operator)}
			if len(e.Values) > 0 {
				em["values"] = toAnySlice(e.Values)
			}
			exprs = append(exprs, em)
		}
		out["matchExpressions"] = exprs
	}
	return out
}
func podTemplateRaw(t corev1.PodTemplateSpec) map[string]any {
	return map[string]any{"metadata": metaRaw(t.ObjectMeta), "spec": podSpecRaw(t.Spec)}
}
