package kubernetes

import (
	"context"
	"fmt"
	"strings"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
)

// Options configures live collection.
type Options struct {
	Namespace   string
	ReleaseName string // optional: filter resources belonging to this Helm release
}

// Result contains collected live resources and check statuses.
type Result struct {
	Inventory *manifest.Inventory
	Checks    []findings.CheckResult
}

// CollectionResult contains all namespace resources and release ownership classification.
// It allows analyzers to separate namespace-wide discovery from release-scoped evaluation.
type CollectionResult struct {
	AllResources     []manifest.Resource
	ReleaseResources []manifest.Resource
	OtherResources   []manifest.Resource
	UnknownResources []manifest.Resource
	Checks           []findings.CheckResult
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
	all, err := c.CollectAll(ctx, opts.Namespace)
	if err != nil {
		return nil, err
	}
	ns := strings.TrimSpace(opts.Namespace)
	if ns == "" {
		ns = "default"
	}
	inv := &manifest.Inventory{Namespace: ns}
	res := &Result{Inventory: inv, Checks: all.Checks}
	if strings.TrimSpace(opts.ReleaseName) == "" {
		inv.Resources = append(inv.Resources, all.AllResources...)
		return res, nil
	}
	inv.Resources = append(inv.Resources, all.ReleaseResourcesFor(opts.ReleaseName)...)
	for i := range res.Checks {
		if strings.HasPrefix(res.Checks[i].Name, "kubernetes-api-") && res.Checks[i].Status == findings.CheckCompleted {
			res.Checks[i].Reason += fmt.Sprintf(" (filtered to release %q)", opts.ReleaseName)
		}
	}
	return res, nil
}

// CollectAll collects namespace resources and classifies ownership for the requested release.
// It never filters out namespace resources before analysis; classification is metadata only.
func (c *Collector) CollectAll(ctx context.Context, namespace string) (*CollectionResult, error) {
	if c.client == nil {
		return nil, fmt.Errorf("kubernetes client is nil")
	}
	ns := strings.TrimSpace(namespace)
	if ns == "" {
		ns = "default"
	}
	res := &CollectionResult{}

	type fetch struct {
		name string
		fn   func(context.Context, string) ([]manifest.Resource, error)
	}
	fetches := []fetch{
		{name: "pods", fn: c.collectPods},
		{name: "namespaces", fn: c.collectNamespaces},
		{name: "services", fn: c.collectServices},
		{name: "endpointslices", fn: c.collectEndpointSlices},
		{name: "deployments", fn: c.collectDeployments},
		{name: "statefulsets", fn: c.collectStatefulSets},
		{name: "daemonsets", fn: c.collectDaemonSets},
		{name: "replicasets", fn: c.collectReplicaSets},
		{name: "jobs", fn: c.collectJobs},
		{name: "cronjobs", fn: c.collectCronJobs},
		{name: "networkpolicies", fn: c.collectNetworkPolicies},
		{name: "serviceaccounts", fn: c.collectServiceAccounts},
		{name: "roles", fn: c.collectRoles},
		{name: "rolebindings", fn: c.collectRoleBindings},
		{name: "horizontalpodautoscalers", fn: c.collectHorizontalPodAutoscalers},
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
		res.AllResources = append(res.AllResources, items...)
		res.Checks = append(res.Checks, findings.CheckResult{
			Name: "kubernetes-api-" + f.name, Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI,
			Reason: fmt.Sprintf("collected %d %s", len(items), f.name),
		})
	}
	return res, nil
}

func (r *CollectionResult) ReleaseResourcesFor(releaseName string) []manifest.Resource {
	if r == nil {
		return nil
	}
	out := make([]manifest.Resource, 0, len(r.AllResources))
	for _, item := range r.AllResources {
		own := ReleaseOwnership(item, releaseName)
		cp := item
		ownCopy := own
		cp.Ownership = &ownCopy
		if own.Confidence == manifest.OwnershipStrong {
			out = append(out, cp)
		}
	}
	return out
}

// ClassifyReleaseOwnership annotates resources with ownership metadata for a release.
func ClassifyReleaseOwnership(resources []manifest.Resource, releaseName string) (release, other, unknown []manifest.Resource) {
	for _, item := range resources {
		own := ReleaseOwnership(item, releaseName)
		cp := item
		ownCopy := own
		cp.Ownership = &ownCopy
		switch own.Confidence {
		case manifest.OwnershipStrong:
			release = append(release, cp)
		case manifest.OwnershipNone:
			other = append(other, cp)
		default:
			unknown = append(unknown, cp)
		}
	}
	return release, other, unknown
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

// ReleaseOwnership evaluates Helm release ownership metadata conservatively.
// It never treats name-prefix matches as ownership evidence.
func ReleaseOwnership(r manifest.Resource, releaseName string) manifest.Ownership {
	releaseName = strings.TrimSpace(releaseName)
	own := manifest.Ownership{Release: releaseName, Confidence: manifest.OwnershipUnknown}
	if releaseName == "" {
		own.Confidence = manifest.OwnershipNone
		return own
	}
	managedBy, hasManaged := r.Labels["app.kubernetes.io/managed-by"]
	instance, hasInstance := r.Labels["app.kubernetes.io/instance"]
	annRelease, hasAnnRelease := r.Annotations["meta.helm.sh/release-name"]
	annNS, hasAnnNS := r.Annotations["meta.helm.sh/release-namespace"]
	legacy, hasLegacy := r.Labels["release"]

	strongMatch := false
	strongConflict := false

	if hasInstance {
		if instance == releaseName {
			if !hasManaged || strings.EqualFold(managedBy, "Helm") {
				strongMatch = true
				own.Evidence = append(own.Evidence, "label:app.kubernetes.io/instance")
				if hasManaged {
					own.Evidence = append(own.Evidence, "label:app.kubernetes.io/managed-by=Helm")
				}
			} else {
				strongConflict = true
				own.Conflicts = append(own.Conflicts, "app.kubernetes.io/instance matches but managed-by is not Helm")
			}
		} else {
			if !hasManaged || strings.EqualFold(managedBy, "Helm") {
				strongConflict = true
				own.Conflicts = append(own.Conflicts, "app.kubernetes.io/instance belongs to different release")
			}
		}
	}
	if hasAnnRelease {
		if annRelease == releaseName {
			if !hasAnnNS || r.Namespace == "" || annNS == r.Namespace {
				strongMatch = true
				own.Evidence = append(own.Evidence, "annotation:meta.helm.sh/release-name")
				if hasAnnNS {
					own.Evidence = append(own.Evidence, "annotation:meta.helm.sh/release-namespace")
				}
			} else {
				strongConflict = true
				own.Conflicts = append(own.Conflicts, "meta.helm.sh/release-namespace conflicts")
			}
		} else {
			strongConflict = true
			own.Conflicts = append(own.Conflicts, "meta.helm.sh/release-name belongs to different release")
		}
	}
	if hasLegacy {
		if legacy == releaseName {
			if !hasManaged || strings.EqualFold(managedBy, "Helm") {
				strongMatch = true
				own.Evidence = append(own.Evidence, "label:release")
			}
		} else if !hasManaged || strings.EqualFold(managedBy, "Helm") {
			strongConflict = true
			own.Conflicts = append(own.Conflicts, "legacy release label belongs to different release")
		}
	}

	if strongMatch && !strongConflict {
		own.Confidence = manifest.OwnershipStrong
		return own
	}
	if strongConflict {
		own.Confidence = manifest.OwnershipNone
		return own
	}
	if hasInstance || hasAnnRelease || hasLegacy || hasManaged {
		own.Confidence = manifest.OwnershipUnknown
		return own
	}
	own.Confidence = manifest.OwnershipUnknown
	return own
}

func belongsToRelease(r manifest.Resource, releaseName string) bool {
	own := ReleaseOwnership(r, releaseName)
	return own.Confidence == manifest.OwnershipStrong
}

func filterByRelease(items []manifest.Resource, releaseName string) []manifest.Resource {
	releaseName = strings.TrimSpace(releaseName)
	if releaseName == "" {
		return items
	}
	out := make([]manifest.Resource, 0, len(items))
	for _, r := range items {
		if belongsToRelease(r, releaseName) {
			out = append(out, r)
		}
	}
	return out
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

// collectNamespaces lists cluster-scoped Namespace objects so live
// NetworkPolicy peer namespaceSelectors can be resolved against actual
// namespace labels. Listing namespaces is cluster-scoped; when RBAC denies it
// the failure is reported as a skipped check and namespace selectors stay
// unresolved rather than being assumed to match or not match.
func (c *Collector) collectNamespaces(ctx context.Context, _ string) ([]manifest.Resource, error) {
	list, err := c.client.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]manifest.Resource, 0, len(list.Items))
	for i := range list.Items {
		ns := &list.Items[i]
		raw := map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": metaRaw(ns.ObjectMeta)}
		out = append(out, baseResource("v1", "Namespace", "", ns.Name, ns.Labels, ns.Annotations, raw))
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

func (c *Collector) collectHorizontalPodAutoscalers(ctx context.Context, ns string) ([]manifest.Resource, error) {
	list, err := c.client.AutoscalingV2().HorizontalPodAutoscalers(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]manifest.Resource, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, horizontalPodAutoscalerResource(&list.Items[i]))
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

func (c *Collector) collectNetworkPolicies(ctx context.Context, ns string) ([]manifest.Resource, error) {
	list, err := c.client.NetworkingV1().NetworkPolicies(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]manifest.Resource, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, networkPolicyResource(&list.Items[i]))
	}
	return out, nil
}

func (c *Collector) collectServiceAccounts(ctx context.Context, ns string) ([]manifest.Resource, error) {
	list, err := c.client.CoreV1().ServiceAccounts(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]manifest.Resource, 0, len(list.Items))
	for i := range list.Items {
		sa := &list.Items[i]
		raw := map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": metaRaw(sa.ObjectMeta)}
		if sa.AutomountServiceAccountToken != nil {
			raw["automountServiceAccountToken"] = *sa.AutomountServiceAccountToken
		}
		out = append(out, baseResource("v1", "ServiceAccount", sa.Namespace, sa.Name, sa.Labels, sa.Annotations, raw))
	}
	return out, nil
}

func (c *Collector) collectRoles(ctx context.Context, ns string) ([]manifest.Resource, error) {
	list, err := c.client.RbacV1().Roles(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]manifest.Resource, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, roleResource(&list.Items[i]))
	}
	return out, nil
}

func (c *Collector) collectRoleBindings(ctx context.Context, ns string) ([]manifest.Resource, error) {
	list, err := c.client.RbacV1().RoleBindings(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]manifest.Resource, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, roleBindingResource(&list.Items[i]))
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
	if m.UID != "" {
		raw["uid"] = string(m.UID)
	}
	if len(m.Labels) > 0 {
		raw["labels"] = stringAnyMap(m.Labels)
	}
	if len(m.Annotations) > 0 {
		raw["annotations"] = stringAnyMap(m.Annotations)
	}
	if len(m.OwnerReferences) > 0 {
		refs := make([]any, 0, len(m.OwnerReferences))
		for _, ref := range m.OwnerReferences {
			rm := map[string]any{"apiVersion": ref.APIVersion, "kind": ref.Kind, "name": ref.Name}
			// uid and controller are required to resolve Pod -> ReplicaSet ->
			// Deployment ownership and to detect name reuse after recreation.
			// Both come from objects already listed; no extra API call is made.
			if ref.UID != "" {
				rm["uid"] = string(ref.UID)
			}
			if ref.Controller != nil {
				rm["controller"] = *ref.Controller
			}
			if ref.BlockOwnerDeletion != nil {
				rm["blockOwnerDeletion"] = *ref.BlockOwnerDeletion
			}
			refs = append(refs, rm)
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
		if p.NodePort != 0 {
			pm["nodePort"] = int(p.NodePort)
		}
		ports = append(ports, pm)
	}
	spec := map[string]any{"selector": stringAnyMap(s.Spec.Selector), "ports": ports}
	if s.Spec.Type != "" {
		spec["type"] = string(s.Spec.Type)
	}
	if len(s.Spec.ExternalIPs) > 0 {
		spec["externalIPs"] = toAnySlice(s.Spec.ExternalIPs)
	}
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
		// Readiness is tri-state. An absent ready condition is left absent so
		// analyzers can treat it as unknown instead of confirmed ready.
		if e.Conditions.Ready != nil {
			ep["ready"] = *e.Conditions.Ready
		}
		if e.Conditions.Serving != nil {
			ep["serving"] = *e.Conditions.Serving
		}
		if e.Conditions.Terminating != nil {
			ep["terminating"] = *e.Conditions.Terminating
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
	initContainers := []any{}
	for _, c := range spec.InitContainers {
		initContainers = append(initContainers, containerRaw(c))
	}
	raw := map[string]any{"containers": containers}
	if len(initContainers) > 0 {
		raw["initContainers"] = initContainers
	}
	if sc := podSecurityContextRaw(spec.SecurityContext); len(sc) > 0 {
		raw["securityContext"] = sc
	}
	if spec.ServiceAccountName != "" {
		raw["serviceAccountName"] = spec.ServiceAccountName
	}
	if spec.DeprecatedServiceAccount != "" {
		raw["serviceAccount"] = spec.DeprecatedServiceAccount
	}
	if spec.AutomountServiceAccountToken != nil {
		raw["automountServiceAccountToken"] = *spec.AutomountServiceAccountToken
	}
	if len(spec.Volumes) > 0 {
		vols := []any{}
		for _, v := range spec.Volumes {
			vm := map[string]any{"name": v.Name}
			if v.HostPath != nil {
				vm["hostPath"] = map[string]any{"path": v.HostPath.Path}
			}
			if v.Projected != nil {
				sources := []any{}
				for _, source := range v.Projected.Sources {
					if source.ServiceAccountToken == nil {
						continue
					}
					token := map[string]any{"path": source.ServiceAccountToken.Path}
					if source.ServiceAccountToken.Audience != "" {
						token["audience"] = source.ServiceAccountToken.Audience
					}
					if source.ServiceAccountToken.ExpirationSeconds != nil {
						token["expirationSeconds"] = *source.ServiceAccountToken.ExpirationSeconds
					}
					sources = append(sources, map[string]any{"serviceAccountToken": token})
				}
				if len(sources) > 0 {
					vm["projected"] = map[string]any{"sources": sources}
				}
			}
			vols = append(vols, vm)
		}
		raw["volumes"] = vols
	}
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
	if sc := containerSecurityContextRaw(c.SecurityContext); len(sc) > 0 {
		m["securityContext"] = sc
	}
	if res := resourceRequirementsRaw(c.Resources); len(res) > 0 {
		m["resources"] = res
	}
	if len(c.Env) > 0 {
		env := []any{}
		for _, e := range c.Env {
			em := map[string]any{"name": e.Name}
			if e.Value != "" {
				em["value"] = e.Value
			}
			env = append(env, em)
		}
		m["env"] = env
	}
	if len(c.VolumeMounts) > 0 {
		mounts := []any{}
		for _, mount := range c.VolumeMounts {
			mounts = append(mounts, map[string]any{
				"name": mount.Name, "mountPath": mount.MountPath, "readOnly": mount.ReadOnly,
			})
		}
		m["volumeMounts"] = mounts
	}
	return m
}

func podSecurityContextRaw(sc *corev1.PodSecurityContext) map[string]any {
	if sc == nil {
		return nil
	}
	out := map[string]any{}
	if sc.RunAsNonRoot != nil {
		out["runAsNonRoot"] = *sc.RunAsNonRoot
	}
	if sc.RunAsUser != nil {
		out["runAsUser"] = int64(*sc.RunAsUser)
	}
	if sc.RunAsGroup != nil {
		out["runAsGroup"] = int64(*sc.RunAsGroup)
	}
	if sc.FSGroup != nil {
		out["fsGroup"] = int64(*sc.FSGroup)
	}
	return out
}

func containerSecurityContextRaw(sc *corev1.SecurityContext) map[string]any {
	if sc == nil {
		return nil
	}
	out := map[string]any{}
	if sc.Privileged != nil {
		out["privileged"] = *sc.Privileged
	}
	if sc.AllowPrivilegeEscalation != nil {
		out["allowPrivilegeEscalation"] = *sc.AllowPrivilegeEscalation
	}
	if sc.RunAsNonRoot != nil {
		out["runAsNonRoot"] = *sc.RunAsNonRoot
	}
	if sc.RunAsUser != nil {
		out["runAsUser"] = int64(*sc.RunAsUser)
	}
	if sc.ReadOnlyRootFilesystem != nil {
		out["readOnlyRootFilesystem"] = *sc.ReadOnlyRootFilesystem
	}
	if sc.Capabilities != nil {
		caps := map[string]any{}
		if len(sc.Capabilities.Add) > 0 {
			caps["add"] = toAnySliceFromCaps(sc.Capabilities.Add)
		}
		if len(sc.Capabilities.Drop) > 0 {
			caps["drop"] = toAnySliceFromCaps(sc.Capabilities.Drop)
		}
		if len(caps) > 0 {
			out["capabilities"] = caps
		}
	}
	return out
}

func toAnySliceFromCaps(in []corev1.Capability) []any {
	out := make([]any, 0, len(in))
	for _, v := range in {
		out = append(out, string(v))
	}
	return out
}

func resourceRequirementsRaw(rr corev1.ResourceRequirements) map[string]any {
	out := map[string]any{}
	if len(rr.Requests) > 0 {
		out["requests"] = resourceListRaw(rr.Requests)
	}
	if len(rr.Limits) > 0 {
		out["limits"] = resourceListRaw(rr.Limits)
	}
	return out
}

func resourceListRaw(list corev1.ResourceList) map[string]any {
	out := map[string]any{}
	for name, qty := range list {
		out[string(name)] = qty.String()
	}
	return out
}

func deploymentResource(d *appsv1.Deployment) manifest.Resource {
	spec := map[string]any{"selector": selectorRaw(d.Spec.Selector), "template": podTemplateRaw(d.Spec.Template)}
	if d.Spec.Replicas != nil {
		spec["replicas"] = int(*d.Spec.Replicas)
	}
	raw := map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": metaRaw(d.ObjectMeta), "spec": spec}
	return baseResource("apps/v1", "Deployment", d.Namespace, d.Name, d.Labels, d.Annotations, raw)
}
func statefulSetResource(s *appsv1.StatefulSet) manifest.Resource {
	spec := map[string]any{"selector": selectorRaw(s.Spec.Selector), "template": podTemplateRaw(s.Spec.Template)}
	if s.Spec.Replicas != nil {
		spec["replicas"] = int(*s.Spec.Replicas)
	}
	raw := map[string]any{"apiVersion": "apps/v1", "kind": "StatefulSet", "metadata": metaRaw(s.ObjectMeta), "spec": spec}
	return baseResource("apps/v1", "StatefulSet", s.Namespace, s.Name, s.Labels, s.Annotations, raw)
}
func daemonSetResource(d *appsv1.DaemonSet) manifest.Resource {
	raw := map[string]any{"apiVersion": "apps/v1", "kind": "DaemonSet", "metadata": metaRaw(d.ObjectMeta),
		"spec": map[string]any{"selector": selectorRaw(d.Spec.Selector), "template": podTemplateRaw(d.Spec.Template)}}
	return baseResource("apps/v1", "DaemonSet", d.Namespace, d.Name, d.Labels, d.Annotations, raw)
}
func replicaSetResource(r *appsv1.ReplicaSet) manifest.Resource {
	spec := map[string]any{"selector": selectorRaw(r.Spec.Selector), "template": podTemplateRaw(r.Spec.Template)}
	if r.Spec.Replicas != nil {
		spec["replicas"] = int(*r.Spec.Replicas)
	}
	raw := map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "metadata": metaRaw(r.ObjectMeta), "spec": spec}
	return baseResource("apps/v1", "ReplicaSet", r.Namespace, r.Name, r.Labels, r.Annotations, raw)
}

func horizontalPodAutoscalerResource(h *autoscalingv2.HorizontalPodAutoscaler) manifest.Resource {
	spec := map[string]any{}
	if h.Spec.ScaleTargetRef.Name != "" {
		spec["scaleTargetRef"] = map[string]any{
			"apiVersion": h.Spec.ScaleTargetRef.APIVersion,
			"kind":       h.Spec.ScaleTargetRef.Kind,
			"name":       h.Spec.ScaleTargetRef.Name,
		}
	}
	raw := map[string]any{"apiVersion": "autoscaling/v2", "kind": "HorizontalPodAutoscaler", "metadata": metaRaw(h.ObjectMeta), "spec": spec}
	return baseResource("autoscaling/v2", "HorizontalPodAutoscaler", h.Namespace, h.Name, h.Labels, h.Annotations, raw)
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

func networkPolicyResource(np *networkingv1.NetworkPolicy) manifest.Resource {
	u := unstructuredMap(np)
	raw := map[string]any{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": metaRaw(np.ObjectMeta)}
	if spec, ok := u["spec"]; ok {
		raw["spec"] = spec
	}
	return baseResource("networking.k8s.io/v1", "NetworkPolicy", np.Namespace, np.Name, np.Labels, np.Annotations, raw)
}

func roleResource(r *rbacv1.Role) manifest.Resource {
	u := unstructuredMap(r)
	raw := map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": metaRaw(r.ObjectMeta)}
	if rules, ok := u["rules"]; ok {
		raw["rules"] = rules
	}
	return baseResource("rbac.authorization.k8s.io/v1", "Role", r.Namespace, r.Name, r.Labels, r.Annotations, raw)
}

func roleBindingResource(rb *rbacv1.RoleBinding) manifest.Resource {
	u := unstructuredMap(rb)
	raw := map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": metaRaw(rb.ObjectMeta)}
	if roleRef, ok := u["roleRef"]; ok {
		raw["roleRef"] = roleRef
	}
	if subjects, ok := u["subjects"]; ok {
		raw["subjects"] = subjects
	}
	return baseResource("rbac.authorization.k8s.io/v1", "RoleBinding", rb.Namespace, rb.Name, rb.Labels, rb.Annotations, raw)
}

func unstructuredMap(obj any) map[string]any {
	u, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		return map[string]any{}
	}
	return u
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
