package analyzer

import (
	"fmt"
	"sort"
	"strings"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

type podTemplate struct {
	Resource      manifest.Resource
	PodLabels     map[string]string
	Containers    []containerSpec
	IsWorkloadPod bool
}

type containerSpec struct {
	Name            string
	Ports           []containerPort
	SecurityContext map[string]any
	Image           string
	Raw             map[string]any
	Init            bool
	Ephemeral       bool
}

type containerPort struct {
	Name          string
	ContainerPort int32
	Protocol      string
}

func workloadKinds() map[string]bool {
	return map[string]bool{
		"deployment": true, "statefulset": true, "daemonset": true, "job": true, "cronjob": true, "pod": true, "replicaset": true, "replicationcontroller": true,
	}
}

func isPodWorkload(kind string) bool {
	return workloadKinds()[strings.ToLower(kind)]
}

func extractPodTemplate(r manifest.Resource) (podTemplate, bool) {
	kind := strings.ToLower(r.Kind)
	pt := podTemplate{Resource: r}
	var podSpec map[string]any
	var podMeta map[string]any
	switch kind {
	case "pod":
		podSpec, _ = r.Raw["spec"].(map[string]any)
		podMeta, _ = r.Raw["metadata"].(map[string]any)
		pt.IsWorkloadPod = true
	case "deployment", "replicaset", "daemonset", "statefulset", "job", "replicationcontroller":
		spec, _ := r.Raw["spec"].(map[string]any)
		tmpl, _ := spec["template"].(map[string]any)
		podSpec, _ = tmpl["spec"].(map[string]any)
		podMeta, _ = tmpl["metadata"].(map[string]any)
		pt.IsWorkloadPod = true
	case "cronjob":
		spec, _ := r.Raw["spec"].(map[string]any)
		jobTmpl, _ := spec["jobTemplate"].(map[string]any)
		jobSpec, _ := jobTmpl["spec"].(map[string]any)
		tmpl, _ := jobSpec["template"].(map[string]any)
		podSpec, _ = tmpl["spec"].(map[string]any)
		podMeta, _ = tmpl["metadata"].(map[string]any)
		pt.IsWorkloadPod = true
	default:
		return pt, false
	}
	if podMeta != nil {
		pt.PodLabels = stringMap(podMeta["labels"])
	}
	pt.Containers = extractContainers(podSpec)
	return pt, true
}

func extractContainers(podSpec map[string]any) []containerSpec {
	if podSpec == nil {
		return nil
	}
	var containers []containerSpec
	for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
		rawList, ok := podSpec[field].([]any)
		if !ok {
			continue
		}
		for _, item := range rawList {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			cs := containerSpec{Name: stringValue(m["name"]), Image: stringValue(m["image"]), Raw: m, Init: field == "initContainers", Ephemeral: field == "ephemeralContainers"}
			if sc, ok := m["securityContext"].(map[string]any); ok {
				cs.SecurityContext = sc
			}
			if ports, ok := m["ports"].([]any); ok {
				for _, p := range ports {
					pm, ok := p.(map[string]any)
					if !ok {
						continue
					}
					cp := containerPort{Name: stringValue(pm["name"]), ContainerPort: int32(intValue(pm["containerPort"])), Protocol: strings.ToUpper(stringValue(pm["protocol"]))}
					if cp.Protocol == "" {
						cp.Protocol = "TCP"
					}
					if cp.ContainerPort > 0 || cp.Name != "" {
						cs.Ports = append(cs.Ports, cp)
					}
				}
			}
			containers = append(containers, cs)
		}
	}
	return containers
}

func stringValue(v any) string {
	s, _ := v.(string)
	return s
}

func intValue(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int32:
		return int(n)
	case int64:
		return int(n)
	case float64:
		return int(n)
	case float32:
		return int(n)
	default:
		return 0
	}
}

func boolValue(v any) (bool, bool) {
	b, ok := v.(bool)
	return b, ok
}

func stringMap(v any) map[string]string {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, val := range m {
		if s, ok := val.(string); ok {
			out[k] = s
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func resourceRef(r manifest.Resource, container string) findings.ResourceRef {
	ref := r.ToResourceRef()
	ref.Container = container
	return ref
}

func evidenceSource(r manifest.Resource) findings.EvidenceSource {
	ref := r.Source.TemplatePath
	if ref == "" {
		ref = r.Source.ChartPath
	}
	detail := fmt.Sprintf("documentIndex=%d", r.Source.DocumentIndex)
	if r.Source.Hook {
		detail += " hook=true"
		if events := strings.TrimSpace(r.Annotations["helm.sh/hook"]); events != "" {
			detail += " hookEvents=" + events
		}
	}
	return findings.EvidenceSource{Type: "manifest", Reference: ref, Detail: detail}
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func formatSelector(selector map[string]string) string {
	if len(selector) == 0 {
		return "{}"
	}
	keys := sortedKeys(selector)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%s", k, selector[k]))
	}
	return strings.Join(parts, ",")
}

func selectorMatches(selector, labels map[string]string) bool {
	return len(selector) > 0 && labelsContain(labels, selector)
}

// An empty label value still requires the key to be present.
func labelsContain(labels, required map[string]string) bool {
	for k, v := range required {
		if got, exists := labels[k]; !exists || got != v {
			return false
		}
	}
	return true
}

// selectorMatchesSpec supports matchLabels and matchExpressions (In, NotIn, Exists, DoesNotExist).
// Invalid selectors return ok=false so callers can avoid definitive security findings.
func selectorMatchesSpec(selector map[string]any, labels map[string]string) (bool, bool) {
	if len(selector) == 0 {
		return false, true
	}
	ml, hasML := selector["matchLabels"]
	exprsRaw, hasExprs := selector["matchExpressions"]
	matchLabels := map[string]string{}
	if hasML {
		m, ok := ml.(map[string]any)
		if !ok {
			return false, false
		}
		matchLabels = stringMap(m)
	} else if !hasExprs {
		// Plain selector map (e.g. service.spec.selector) treated as matchLabels.
		matchLabels = stringMap(selector)
		if len(matchLabels) == 0 {
			return false, false
		}
	}
	var exprs []any
	if hasExprs {
		ea, ok := exprsRaw.([]any)
		if !ok {
			return false, false
		}
		exprs = ea
	}
	if len(matchLabels) == 0 && len(exprs) == 0 {
		return false, true
	}
	if !labelsContain(labels, matchLabels) {
		return false, true
	}
	for _, e := range exprs {
		em, ok := e.(map[string]any)
		if !ok {
			return false, false
		}
		key := stringValue(em["key"])
		if key == "" {
			return false, false
		}
		op := stringValue(em["operator"])
		valuesRaw, hasValues := em["values"]
		vals := []string{}
		if hasValues {
			va, ok := valuesRaw.([]any)
			if !ok {
				return false, false
			}
			for _, v := range va {
				s, ok := v.(string)
				if !ok {
					return false, false
				}
				vals = append(vals, s)
			}
		}
		labelVal, exists := labels[key]
		switch op {
		case "In":
			if len(vals) == 0 {
				return false, false
			}
			if !exists || !containsString(vals, labelVal) {
				return false, true
			}
		case "NotIn":
			if len(vals) == 0 {
				return false, false
			}
			if exists && containsString(vals, labelVal) {
				return false, true
			}
		case "Exists":
			if hasValues && len(vals) != 0 {
				return false, false
			}
			if !exists {
				return false, true
			}
		case "DoesNotExist":
			if hasValues && len(vals) != 0 {
				return false, false
			}
			if exists {
				return false, true
			}
		default:
			return false, false
		}
	}
	return true, true
}

func containsString(vals []string, s string) bool {
	for _, v := range vals {
		if v == s {
			return true
		}
	}
	return false
}

func namespaceFor(r manifest.Resource, defaultNamespace string) string {
	if r.Namespace != "" {
		return r.Namespace
	}
	if defaultNamespace != "" {
		return defaultNamespace
	}
	return "default"
}

func manifestRef(r manifest.Resource) string {
	ns := r.Namespace
	if ns == "" {
		ns = "_cluster"
	}
	return fmt.Sprintf("%s/%s %s/%s", r.APIVersion, r.Kind, ns, r.Name)
}
