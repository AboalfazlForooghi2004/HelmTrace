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
}

type containerPort struct {
	Name          string
	ContainerPort int32
	Protocol      string
}

func workloadKinds() map[string]bool {
	return map[string]bool{
		"deployment": true, "statefulset": true, "daemonset": true, "job": true, "cronjob": true, "pod": true, "replicaset": true,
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
	case "deployment", "replicaset", "daemonset", "statefulset", "job":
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
			cs := containerSpec{Name: stringValue(m["name"]), Image: stringValue(m["image"])}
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
	return findings.EvidenceSource{Type: "manifest", Reference: ref, Detail: fmt.Sprintf("documentIndex=%d", r.Source.DocumentIndex)}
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
	if len(selector) == 0 {
		return false
	}
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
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
