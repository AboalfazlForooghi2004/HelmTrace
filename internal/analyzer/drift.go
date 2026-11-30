package analyzer

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

// DriftInput contains rendered and live inventories for drift analysis.
type DriftInput struct {
	Rendered  *manifest.Inventory
	Live      *manifest.Inventory
	Namespace string
}

type DriftAnalyzer struct{}

func NewDriftAnalyzer() *DriftAnalyzer { return &DriftAnalyzer{} }

func (a *DriftAnalyzer) Name() string { return "drift-analysis" }

func (a *DriftAnalyzer) Analyze(_ context.Context, input Input) ([]findings.Finding, []findings.CheckResult, error) {
	if input.RenderedInventory == nil || input.LiveInventory == nil {
		return nil, []findings.CheckResult{{Name: a.Name(), Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Reason: "drift analysis not performed: rendered or live inventory missing"}}, nil
	}
	liveByID := map[string]manifest.Resource{}
	for _, r := range input.LiveInventory.Resources {
		liveByID[driftKey(r)] = r
	}
	renderedByID := map[string]manifest.Resource{}
	for _, r := range input.RenderedInventory.Resources {
		renderedByID[driftKey(r)] = r
	}

	var out []findings.Finding
	var checks []findings.CheckResult
	complete := true

	keys := map[string]bool{}
	for k := range renderedByID {
		keys[k] = true
	}
	for k := range liveByID {
		keys[k] = true
	}
	var sortedKeys []string
	for k := range keys {
		sortedKeys = append(sortedKeys, k)
	}
	sort.Strings(sortedKeys)

	for _, k := range sortedKeys {
		r, rok := renderedByID[k]
		l, lok := liveByID[k]
		kind := r.Kind
		if !rok {
			kind = l.Kind
		}
		kindStatus, kindKnown := collectionStatusForKind(input.LiveChecks, kind)
		if rok && !lok {
			if !kindKnown {
				complete = false
				checks = append(checks, findings.CheckResult{Name: "drift-kind-" + strings.ToLower(kind), Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Reason: fmt.Sprintf("kind %s not collected by live collector; cannot confirm rendered resource is missing", kind)})
				continue
			}
			if kindStatus != findings.CheckCompleted {
				complete = false
				checks = append(checks, findings.CheckResult{Name: "drift-kind-" + strings.ToLower(kind), Status: kindStatus, VerificationMethod: findings.VerificationKubernetesAPI, Reason: fmt.Sprintf("collection for kind %s was %s; cannot confirm rendered resource is missing", kind, kindStatus)})
				continue
			}
			out = append(out, driftFinding("HT-DRIFT-001", "Rendered resource missing from live cluster", findings.SeverityMedium, r, findings.StatusConfirmed,
				fmt.Sprintf("rendered resource present but not found in live namespace: %s", manifestRef(r)),
				"Verify the release/resource deployment status and namespace; resource may be missing, renamed, or not applied."))
			continue
		}
		if !rok && lok {
			if !kindKnown || kindStatus != findings.CheckCompleted {
				complete = false
				continue
			}
			if isControllerGeneratedLiveResource(l) {
				continue
			}
			out = append(out, driftFindingLive("HT-DRIFT-002", "Live resource not present in rendered manifests", findings.SeverityLow, l, findings.StatusInferred,
				fmt.Sprintf("live resource exists but not present in rendered manifests: %s", manifestRef(l)),
				"Confirm whether this resource is expected outside the rendered chart/release or indicates drift."))
			continue
		}
		if !kindKnown || kindStatus != findings.CheckCompleted {
			complete = false
			status := findings.CheckSkipped
			if kindKnown {
				status = kindStatus
			}
			checks = append(checks, findings.CheckResult{Name: "drift-kind-" + strings.ToLower(kind), Status: status, VerificationMethod: findings.VerificationKubernetesAPI, Reason: fmt.Sprintf("collection for kind %s is %s; cannot confirm drift comparison", kind, statusOrUnknown(kindKnown, kindStatus))})
			continue
		}
		diffs := compareResource(r, l)
		if len(diffs) == 0 {
			continue
		}
		out = append(out, driftFinding("HT-DRIFT-003", "Rendered resource differs from live resource", findings.SeverityLow, r, findings.StatusConfirmed,
			fmt.Sprintf("resource=%s differences=%s", manifestRef(r), strings.Join(diffs, "; ")),
			"Review chart values/templates or live changes; confirm whether drift is intentional. Static vs kubernetes-api comparison only."))
	}

	status := findings.CheckCompleted
	reason := fmt.Sprintf("compared %d rendered and %d live resources", len(input.RenderedInventory.Resources), len(input.LiveInventory.Resources))
	if !complete {
		status = findings.CheckSkipped
		reason += "; some kinds were unavailable or incomplete so missing/drift results may be partial"
	}
	checks = append(checks, findings.CheckResult{Name: a.Name(), Status: status, VerificationMethod: findings.VerificationKubernetesAPI, Reason: reason})
	return out, checks, nil
}

func collectionStatusForKind(checks []findings.CheckResult, kind string) (findings.CheckStatus, bool) {
	name := collectionCheckNameForKind(kind)
	if name == "" {
		return "", false
	}
	for _, c := range checks {
		if c.Name == name {
			return c.Status, true
		}
	}
	return "", false
}

func collectionCheckNameForKind(kind string) string {
	switch strings.ToLower(kind) {
	case "namespace", "namespaces":
		return "kubernetes-api-namespaces"
	case "pod", "pods":
		return "kubernetes-api-pods"
	case "service", "services":
		return "kubernetes-api-services"
	case "endpointslice", "endpointslices":
		return "kubernetes-api-endpointslices"
	case "deployment", "deployments":
		return "kubernetes-api-deployments"
	case "statefulset", "statefulsets":
		return "kubernetes-api-statefulsets"
	case "daemonset", "daemonsets":
		return "kubernetes-api-daemonsets"
	case "replicaset", "replicasets":
		return "kubernetes-api-replicasets"
	case "job", "jobs":
		return "kubernetes-api-jobs"
	case "cronjob", "cronjobs":
		return "kubernetes-api-cronjobs"
	case "networkpolicy", "networkpolicies":
		return "kubernetes-api-networkpolicies"
	case "serviceaccount", "serviceaccounts":
		return "kubernetes-api-serviceaccounts"
	case "role", "roles":
		return "kubernetes-api-roles"
	case "rolebinding", "rolebindings":
		return "kubernetes-api-rolebindings"
	default:
		return ""
	}
}

func isControllerGeneratedLiveResource(r manifest.Resource) bool {
	kind := strings.ToLower(r.Kind)
	switch kind {
	case "pod", "replicaset", "endpointslice":
	default:
		return false
	}
	meta, _ := r.Raw["metadata"].(map[string]any)
	if refs, ok := meta["ownerReferences"].([]any); ok && len(refs) > 0 {
		return true
	}
	if kind == "endpointslice" {
		if r.Labels["kubernetes.io/service-name"] != "" || r.Labels["endpointslice.kubernetes.io/managed-by"] != "" {
			return true
		}
	}
	// No reliable ownership evidence: do not suppress standalone resources.
	return false
}

func driftKey(r manifest.Resource) string {
	ns := r.Namespace
	if ns == "" {
		ns = "_cluster"
	}
	group := apiGroup(r.APIVersion)
	return strings.ToLower(group + "|" + r.Kind + "|" + ns + "|" + r.Name)
}

func apiGroup(apiVersion string) string {
	apiVersion = strings.TrimSpace(apiVersion)
	if apiVersion == "" {
		return ""
	}
	if !strings.Contains(apiVersion, "/") {
		// core group, e.g. v1
		return "core"
	}
	parts := strings.SplitN(apiVersion, "/", 2)
	return parts[0]
}

func driftFinding(ruleID, title string, sev findings.Severity, r manifest.Resource, status findings.VerificationStatus, evidence, rec string) findings.Finding {
	return findings.Finding{RuleID: ruleID, Title: title, Severity: sev, Category: findings.CategoryCompliance, Source: "HelmTrace",
		VerificationMethod: findings.VerificationKubernetesAPI, VerificationStatus: status,
		EvidenceSource: evidenceSource(r), Resource: resourceRef(r, ""), Description: "Observed difference between rendered manifests and live Kubernetes API state.", Evidence: evidence, Recommendation: rec, Confidence: findings.ConfidenceMedium}
}
func driftFindingLive(ruleID, title string, sev findings.Severity, r manifest.Resource, status findings.VerificationStatus, evidence, rec string) findings.Finding {
	f := driftFinding(ruleID, title, sev, r, status, evidence, rec)
	f.EvidenceSource = findings.EvidenceSource{Type: "kubernetes-api", Reference: manifestRef(r), Detail: "live resource observed"}
	return f
}

func compareResource(rendered, live manifest.Resource) []string {
	var diffs []string
	// Compare selected meaningful fields to avoid noise from server-managed fields.
	if strings.EqualFold(rendered.Kind, "Service") {
		rspec, _ := rendered.Raw["spec"].(map[string]any)
		lspec, _ := live.Raw["spec"].(map[string]any)
		rsel := formatSelector(stringMap(rspec["selector"]))
		lsel := formatSelector(stringMap(lspec["selector"]))
		if rsel != lsel {
			diffs = append(diffs, fmt.Sprintf("spec.selector rendered=%q live=%q", rsel, lsel))
		}
		rports := servicePortsSummary(rspec)
		lports := servicePortsSummary(lspec)
		if rports != lports {
			diffs = append(diffs, fmt.Sprintf("spec.ports rendered=%q live=%q", rports, lports))
		}
		rtype := stringValue(rspec["type"])
		ltype := stringValue(lspec["type"])
		if rtype == "" {
			rtype = "ClusterIP"
		}
		if ltype == "" {
			ltype = "ClusterIP"
		}
		if rtype != ltype {
			diffs = append(diffs, fmt.Sprintf("spec.type rendered=%q live=%q", rtype, ltype))
		}
		return diffs
	}
	if ptR, ok := extractPodTemplate(rendered); ok {
		ptL, okL := extractPodTemplate(live)
		if okL {
			if formatSelector(ptR.PodLabels) != formatSelector(ptL.PodLabels) {
				diffs = append(diffs, fmt.Sprintf("podTemplate.labels rendered=%q live=%q", formatSelector(ptR.PodLabels), formatSelector(ptL.PodLabels)))
			}
			rc := containerImagesSummary(ptR.Containers)
			lc := containerImagesSummary(ptL.Containers)
			if rc != lc {
				diffs = append(diffs, fmt.Sprintf("containers rendered=%q live=%q", rc, lc))
			}
		}
	}
	return diffs
}

func servicePortsSummary(spec map[string]any) string {
	ports, _ := spec["ports"].([]any)
	var parts []string
	for _, p := range ports {
		pm, ok := p.(map[string]any)
		if !ok {
			continue
		}
		name := stringValue(pm["name"])
		port := intValue(pm["port"])
		tp := fmt.Sprint(pm["targetPort"])
		proto := strings.ToUpper(stringValue(pm["protocol"]))
		if proto == "" {
			proto = "TCP"
		}
		parts = append(parts, fmt.Sprintf("%s:%d->%s/%s", name, port, tp, proto))
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}
func containerImagesSummary(cs []containerSpec) string {
	var parts []string
	for _, c := range cs {
		parts = append(parts, c.Name+"="+c.Image)
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}
