package analyzer

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

type LiveSelectorAnalyzer struct{}

func NewLiveSelectorAnalyzer() *LiveSelectorAnalyzer { return &LiveSelectorAnalyzer{} }

func (a *LiveSelectorAnalyzer) Name() string { return "live-selector-analysis" }

func (a *LiveSelectorAnalyzer) Analyze(_ context.Context, input Input) ([]findings.Finding, []findings.CheckResult, error) {
	if input.LiveInventory == nil && len(input.LiveAllResources) == 0 {
		return nil, []findings.CheckResult{{Name: a.Name(), Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Reason: "live selector analysis not performed: no live inventory"}}, nil
	}
	podStatus, podKnown := collectionStatusForKind(input.LiveChecks, "Pod")
	esStatus, esKnown := collectionStatusForKind(input.LiveChecks, "EndpointSlice")
	svcStatus, svcKnown := collectionStatusForKind(input.LiveChecks, "Service")
	if !podKnown || podStatus != findings.CheckCompleted || !esKnown || esStatus != findings.CheckCompleted {
		reason := fmt.Sprintf("live selector analysis incomplete: pods=%s endpointslices=%s services=%s", statusOrUnknown(podKnown, podStatus), statusOrUnknown(esKnown, esStatus), statusOrUnknown(svcKnown, svcStatus))
		return nil, []findings.CheckResult{{Name: a.Name(), Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Reason: reason}}, nil
	}

	allLive := input.LiveAllResources
	if len(allLive) == 0 && input.LiveInventory != nil {
		allLive = input.LiveInventory.Resources
	}
	renderedServices, renderedWorkloads := collectSelectorResources(nilSafeResources(input.RenderedInventory))
	allLiveServices, allLiveWorkloads := collectSelectorResources(allLive)
	livePods := collectLivePods(allLive)
	endpointSlices := collectEndpointSlices(allLive)

	if !svcKnown || svcStatus != findings.CheckCompleted {
		reason := fmt.Sprintf("live selector analysis incomplete: services=%s", statusOrUnknown(svcKnown, svcStatus))
		if len(allLiveServices) == 0 && len(renderedServices) > 0 {
			reason += "; rendered Services available as declared intent only, live service verification incomplete"
		}
		return nil, []findings.CheckResult{{Name: a.Name(), Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Reason: reason}}, nil
	}

	// Determine which live services are in scope for release-scoped analysis.
	liveServices := allLiveServices
	if strings.TrimSpace(input.ReleaseName) != "" {
		liveServices = filterServicesForRelease(allLiveServices, input.ReleaseName)
	}

	liveSvcByKey := map[string]manifest.Resource{}
	for _, svc := range liveServices {
		liveSvcByKey[svc.Namespace+"/"+svc.Name] = svc
	}

	var out []findings.Finding
	for _, liveSvc := range liveServices {
		sel := serviceSelectorSpec(liveSvc)
		ns := namespaceFor(liveSvc, input.Namespace)
		svcType := serviceTypeFromRaw(liveSvc)
		if len(sel) == 0 {
			// Selectorless/ExternalName services: do not emit selector-mismatch findings based on label selection.
			// If manually managed EndpointSlices exist, they are not selector-based backends.
			continue
		}
		_ = svcType
		renderedSvc, hasRendered := findMatchingRenderedService(liveSvc, renderedServices)
		expectedWorkloads := []string{}
		if hasRendered {
			if ew, ok := expectedRenderedWorkloadsSpec(sel, ns, renderedWorkloads, input.Namespace); ok {
				expectedWorkloads = ew
			}
		}

		matchedPods, ok := matchLivePodsSpec(sel, ns, livePods)
		if !ok {
			out = append(out, liveFinding("HT-LIVE-SVC-005", "Service selector is invalid or unsupported; live match not conclusive", findings.SeverityLow, liveSvc, findings.StatusInferred,
				fmt.Sprintf("service=%s namespace=%s selector=%s", manifestRef(liveSvc), ns, formatSelectorSpec(sel)),
				"Selector semantics are invalid or unsupported; HelmTrace did not produce a definitive live selector match finding."))
			continue
		}
		matchedReadyPods := filterReadyPods(matchedPods)
		unknownReadiness := hasUnknownReadiness(matchedPods)
		matchedLiveWorkloads, ok := matchedWorkloadNamesSpec(sel, ns, allLiveWorkloads, input.Namespace)
		if !ok {
			continue
		}
		esForSvc := endpointSlicesForService(liveSvc.Name, ns, endpointSlices)

		if len(matchedReadyPods) == 0 {
			if unknownReadiness {
				out = append(out, liveFinding("HT-LIVE-SVC-001", "Service selector matches Pods with unknown readiness", findings.SeverityLow, liveSvc, findings.StatusInferred,
					fmt.Sprintf("service=%s namespace=%s selector=%s matchedReadyPods=[] matchedPods=%s unknownReadiness=true endpointSlices=%d", manifestRef(liveSvc), ns, formatSelectorSpec(sel), strings.Join(podNames(matchedPods), ","), len(esForSvc)),
					"Pod readiness is unknown; verify pod conditions before concluding no ready backends exist."))
			} else {
				out = append(out, liveFinding("HT-LIVE-SVC-001", "Service selector matches no ready live Pods", findings.SeverityMedium, liveSvc, findings.StatusConfirmed,
					fmt.Sprintf("service=%s namespace=%s selector=%s matchedReadyPods=[] matchedPods=%s endpointSlices=%d", manifestRef(liveSvc), ns, formatSelectorSpec(sel), strings.Join(podNames(matchedPods), ","), len(esForSvc)),
					"Verify Service selector labels and workload pod readiness/labels in the live cluster. This is a live Kubernetes API observation."))
			}
		}

		if hasRendered && !sameStringSet(expectedWorkloads, matchedLiveWorkloads) {
			renderedSel := serviceSelectorSpec(renderedSvc)
			// Only compare rendered expectation when live selector matches rendered selector; selector drift is handled by drift analyzer.
			if selectorSpecsEqual(renderedSel, sel) {
				hasUnexpectedLive := false
				for _, lw := range matchedLiveWorkloads {
					if !containsString(expectedWorkloads, lw) {
						hasUnexpectedLive = true
						break
					}
				}
				missingExpectedLive := false
				for _, ew := range expectedWorkloads {
					if !containsString(matchedLiveWorkloads, ew) {
						missingExpectedLive = true
						break
					}
				}
				if hasUnexpectedLive || (missingExpectedLive && len(matchedLiveWorkloads) > 0) {
					out = append(out, liveFinding("HT-LIVE-SVC-002", "Live Pod/workload matches differ from rendered expectations", findings.SeverityMedium, liveSvc, findings.StatusInferred,
						fmt.Sprintf("service=%s namespace=%s renderedSelector=%s liveSelector=%s expectedRenderedWorkloads=%s matchedLiveWorkloads=%s matchedReadyPods=%s", manifestRef(liveSvc), ns, formatSelectorSpec(renderedSel), formatSelectorSpec(sel), strings.Join(expectedWorkloads, ","), strings.Join(matchedLiveWorkloads, ","), strings.Join(podNames(matchedReadyPods), ",")),
						"Review selector intent and live workload labels. This indicates potential unintended Service backend selection, not confirmed exploitation."))
				}
			}
		}

		// Release isolation: Service in release A should not silently select Pods owned by release B.
		if strings.TrimSpace(input.ReleaseName) != "" {
			unexpectedPods, unknownOwnershipPods := unexpectedReleasePods(matchedReadyPods, input.ReleaseName)
			if len(unexpectedPods) > 0 {
				out = append(out, liveFinding("HT-LIVE-SVC-006", "Service selector matches Pods outside requested release ownership", findings.SeverityHigh, liveSvc, findings.StatusInferred,
					fmt.Sprintf("service=%s namespace=%s release=%s selector=%s unexpectedPods=%s ownershipEvidence=strong-conflict", manifestRef(liveSvc), ns, input.ReleaseName, formatSelectorSpec(sel), strings.Join(unexpectedPods, ",")),
					"Ensure Service selectors are release-scoped. A Service matching Pods from another release may indicate unintended backend selection; confirm Pod ownership metadata and selector labels."))
			}
			if len(unknownOwnershipPods) > 0 {
				out = append(out, liveFinding("HT-LIVE-SVC-007", "Service selector matches Pods with unknown release ownership", findings.SeverityLow, liveSvc, findings.StatusInferred,
					fmt.Sprintf("service=%s namespace=%s release=%s selector=%s unknownOwnershipPods=%s ownershipEvidence=absent-or-inconclusive", manifestRef(liveSvc), ns, input.ReleaseName, formatSelectorSpec(sel), strings.Join(unknownOwnershipPods, ",")),
					"Confirm whether these Pods belong to the requested release. HelmTrace could not determine ownership from Helm labels/annotations, so it does not claim the Pods belong to another release."))
			}
		}

		if len(esForSvc) == 0 {
			if len(matchedReadyPods) > 0 {
				out = append(out, liveFinding("HT-LIVE-SVC-003", "No EndpointSlices observed for Service selector match", findings.SeverityLow, liveSvc, findings.StatusInferred,
					fmt.Sprintf("service=%s namespace=%s selector=%s matchedReadyPods=%s endpointSlices=[]", manifestRef(liveSvc), ns, formatSelectorSpec(sel), strings.Join(podNames(matchedReadyPods), ",")),
					"Confirm Service endpoints are populated as expected. Missing EndpointSlices can indicate manual endpoints, collection/labeling limitations, or transient state."))
			}
			continue
		}
		esBackends, hasUnresolved, unresolvedRefs := endpointSliceBackends(esForSvc)
		if hasUnresolved || unknownReadiness {
			out = append(out, liveFinding("HT-LIVE-SVC-004", "EndpointSlice backend comparison inconclusive", findings.SeverityLow, liveSvc, findings.StatusInferred,
				fmt.Sprintf("service=%s namespace=%s selector=%s matchedReadyPods=%s endpointSlices=%d unresolvedTargetRefs=%s unknownReadiness=%t", manifestRef(liveSvc), ns, formatSelectorSpec(sel), strings.Join(podNames(matchedReadyPods), ","), len(esForSvc), strings.Join(unresolvedRefs, ","), unknownReadiness),
				"EndpointSlice targetRefs or Pod readiness could not be fully resolved; HelmTrace did not confirm a backend mismatch."))
			continue
		}
		podSet := map[string]bool{}
		for _, p := range matchedReadyPods {
			podSet[p.Namespace+"/"+p.Name] = true
		}
		var missingInES, extraInES []string
		for p := range podSet {
			if !esBackends[p] {
				missingInES = append(missingInES, p)
			}
		}
		for b := range esBackends {
			if !podSet[b] {
				extraInES = append(extraInES, b)
			}
		}
		sort.Strings(missingInES)
		sort.Strings(extraInES)
		if len(missingInES) > 0 || len(extraInES) > 0 {
			out = append(out, liveFinding("HT-LIVE-SVC-004", "EndpointSlice backends differ from selector-matched ready live Pods", findings.SeverityMedium, liveSvc, findings.StatusConfirmed,
				fmt.Sprintf("service=%s namespace=%s selector=%s matchedReadyPods=%s endpointSliceBackends=%s missingInEndpointSlices=%s extraInEndpointSlices=%s", manifestRef(liveSvc), ns, formatSelectorSpec(sel), strings.Join(podNames(matchedReadyPods), ","), strings.Join(setKeys(esBackends), ","), strings.Join(missingInES, ","), strings.Join(extraInES, ",")),
				"Investigate selector, pod readiness, and EndpointSlice state. This is a live observation; it may indicate drift or transient readiness, not confirmed impersonation."))
		}
	}

	checks := []findings.CheckResult{{Name: a.Name(), Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI, Reason: fmt.Sprintf("analyzed %d live Services, %d live Pods, %d EndpointSlices (namespace-wide before release scoping)", len(liveServices), len(livePods), len(endpointSlices))}}
	_ = liveSvcByKey
	return out, checks, nil
}

func filterServicesForRelease(services []manifest.Resource, releaseName string) []manifest.Resource {
	out := make([]manifest.Resource, 0, len(services))
	for _, svc := range services {
		own := svc.Ownership
		if own == nil {
			o := kubernetesReleaseOwnership(svc, releaseName)
			own = &o
		}
		if own.Confidence == manifest.OwnershipStrong {
			out = append(out, svc)
		}
	}
	return out
}

func kubernetesReleaseOwnership(r manifest.Resource, releaseName string) manifest.Ownership {
	// lightweight mirror of collector ownership rules to avoid import cycle; keep conservative.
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
	strongMatch, strongConflict := false, false
	if hasInstance {
		if instance == releaseName {
			if !hasManaged || strings.EqualFold(managedBy, "Helm") {
				strongMatch = true
			} else {
				strongConflict = true
			}
		} else if !hasManaged || strings.EqualFold(managedBy, "Helm") {
			strongConflict = true
		}
	}
	if hasAnnRelease {
		if annRelease == releaseName {
			if !hasAnnNS || r.Namespace == "" || annNS == r.Namespace {
				strongMatch = true
			} else {
				strongConflict = true
			}
		} else {
			strongConflict = true
		}
	}
	if hasLegacy {
		if legacy == releaseName {
			if !hasManaged || strings.EqualFold(managedBy, "Helm") {
				strongMatch = true
			}
		} else if !hasManaged || strings.EqualFold(managedBy, "Helm") {
			strongConflict = true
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
	own.Confidence = manifest.OwnershipUnknown
	return own
}

func unexpectedReleasePods(pods []livePod, releaseName string) (unexpected, unknown []string) {
	for _, p := range pods {
		own := kubernetesReleaseOwnershipFromLabels(p.Labels, p.Annotations, p.Namespace, releaseName)
		switch own.Confidence {
		case manifest.OwnershipNone:
			unexpected = append(unexpected, p.Namespace+"/"+p.Name)
		case manifest.OwnershipUnknown:
			unknown = append(unknown, p.Namespace+"/"+p.Name)
		}
	}
	sort.Strings(unexpected)
	sort.Strings(unknown)
	return unexpected, unknown
}

func kubernetesReleaseOwnershipFromLabels(labels, annotations map[string]string, namespace, releaseName string) manifest.Ownership {
	r := manifest.Resource{Namespace: namespace, Labels: labels, Annotations: annotations}
	return kubernetesReleaseOwnership(r, releaseName)
}

func selectorSpecsEqual(a, b map[string]any) bool {
	return formatSelectorSpec(a) == formatSelectorSpec(b)
}

func statusOrUnknown(known bool, status findings.CheckStatus) string {
	if !known {
		return "unknown"
	}
	return string(status)
}

func nilSafeResources(inv *manifest.Inventory) []manifest.Resource {
	if inv == nil {
		return nil
	}
	return inv.Resources
}

func liveFinding(ruleID, title string, sev findings.Severity, r manifest.Resource, status findings.VerificationStatus, evidence, rec string) findings.Finding {
	return findings.Finding{RuleID: ruleID, Title: title, Severity: sev, Category: findings.CategoryNetwork, Source: "HelmTrace",
		VerificationMethod: findings.VerificationKubernetesAPI, VerificationStatus: status,
		EvidenceSource: findings.EvidenceSource{Type: "kubernetes-api", Reference: manifestRef(r)}, Resource: resourceRef(r, ""),
		Description: "Live Kubernetes API selector/backend analysis observation.", Evidence: evidence, Recommendation: rec, Confidence: findings.ConfidenceMedium}
}

type livePod struct {
	Namespace, Name string
	Labels          map[string]string
	Annotations     map[string]string
	Ready           *bool
}

func collectLivePods(resources []manifest.Resource) []livePod {
	var out []livePod
	for _, r := range resources {
		if !strings.EqualFold(r.Kind, "Pod") {
			continue
		}
		var ready *bool
		if status, ok := r.Raw["status"].(map[string]any); ok {
			if conds, ok := status["conditions"].([]any); ok {
				for _, c := range conds {
					cm, ok := c.(map[string]any)
					if !ok {
						continue
					}
					if stringValue(cm["type"]) == "Ready" {
						v := strings.EqualFold(stringValue(cm["status"]), "True")
						ready = &v
						break
					}
				}
			}
		}
		out = append(out, livePod{Namespace: r.Namespace, Name: r.Name, Labels: r.Labels, Annotations: r.Annotations, Ready: ready})
	}
	return out
}

func filterReadyPods(pods []livePod) []livePod {
	var out []livePod
	for _, p := range pods {
		if p.Ready != nil && *p.Ready {
			out = append(out, p)
		}
	}
	return out
}

func hasUnknownReadiness(pods []livePod) bool {
	for _, p := range pods {
		if p.Ready == nil {
			return true
		}
	}
	return false
}
func collectEndpointSlices(resources []manifest.Resource) []manifest.Resource {
	var out []manifest.Resource
	for _, r := range resources {
		if strings.EqualFold(r.Kind, "EndpointSlice") {
			out = append(out, r)
		}
	}
	return out
}
func matchLivePodsSpec(sel map[string]any, ns string, pods []livePod) ([]livePod, bool) {
	var out []livePod
	for _, p := range pods {
		if p.Namespace != ns {
			continue
		}
		matches, ok := selectorMatchesSpec(sel, p.Labels)
		if !ok {
			return nil, false
		}
		if matches {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, true
}
func podNames(pods []livePod) []string {
	out := make([]string, 0, len(pods))
	for _, p := range pods {
		out = append(out, p.Namespace+"/"+p.Name)
	}
	sort.Strings(out)
	return out
}
func matchedWorkloadNamesSpec(sel map[string]any, ns string, workloads []podTemplate, defaultNS string) ([]string, bool) {
	var out []string
	for _, wl := range workloads {
		if namespaceFor(wl.Resource, defaultNS) != ns {
			continue
		}
		matches, ok := selectorMatchesSpec(sel, wl.PodLabels)
		if !ok {
			return nil, false
		}
		if matches {
			out = append(out, manifestRef(wl.Resource))
		}
	}
	sort.Strings(out)
	return out, true
}
func expectedRenderedWorkloadsSpec(sel map[string]any, ns string, workloads []podTemplate, defaultNS string) ([]string, bool) {
	return matchedWorkloadNamesSpec(sel, ns, workloads, defaultNS)
}

func serviceSelectorSpec(r manifest.Resource) map[string]any {
	spec, ok := r.Raw["spec"].(map[string]any)
	if !ok {
		return nil
	}
	sel, _ := spec["selector"].(map[string]any)
	if len(sel) > 0 {
		return normalizeSelectorSpec(sel)
	}
	strSel := stringMap(spec["selector"])
	if len(strSel) == 0 {
		return nil
	}
	out := map[string]any{"matchLabels": map[string]any{}}
	ml := out["matchLabels"].(map[string]any)
	for k, v := range strSel {
		ml[k] = v
	}
	return out
}

func normalizeSelectorSpec(sel map[string]any) map[string]any {
	out := map[string]any{}
	if ml := stringMap(sel["matchLabels"]); len(ml) > 0 {
		mlAny := map[string]any{}
		for k, v := range ml {
			mlAny[k] = v
		}
		out["matchLabels"] = mlAny
	}
	if exprs, ok := sel["matchExpressions"].([]any); ok && len(exprs) > 0 {
		out["matchExpressions"] = exprs
	}
	// Tolerate plain selector maps (collector stores map[string]string as map[string]any).
	if len(out) == 0 {
		plain := stringMap(sel)
		if len(plain) > 0 {
			mlAny := map[string]any{}
			for k, v := range plain {
				mlAny[k] = v
			}
			out["matchLabels"] = mlAny
		}
	}
	return out
}

func serviceTypeFromRaw(r manifest.Resource) string {
	spec, _ := r.Raw["spec"].(map[string]any)
	t := stringValue(spec["type"])
	if t == "" {
		return "ClusterIP"
	}
	return t
}

func formatSelectorSpec(sel map[string]any) string {
	ml := stringMap(sel["matchLabels"])
	parts := []string{}
	if len(ml) > 0 {
		parts = append(parts, formatSelector(ml))
	}
	if exprs, ok := sel["matchExpressions"].([]any); ok && len(exprs) > 0 {
		parts = append(parts, fmt.Sprintf("exprs=%d", len(exprs)))
	}
	if len(parts) == 0 {
		return "{}"
	}
	return strings.Join(parts, ",")
}
func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
func endpointSlicesForService(svcName, ns string, slices []manifest.Resource) []manifest.Resource {
	var out []manifest.Resource
	for _, s := range slices {
		if s.Namespace != ns {
			continue
		}
		if s.Labels["kubernetes.io/service-name"] == svcName {
			out = append(out, s)
		}
	}
	return out
}
func endpointSliceBackends(slices []manifest.Resource) (map[string]bool, bool, []string) {
	out := map[string]bool{}
	unresolved := false
	unresolvedRefs := []string{}
	for _, s := range slices {
		eps, _ := s.Raw["endpoints"].([]any)
		for _, e := range eps {
			em, ok := e.(map[string]any)
			if !ok {
				continue
			}
			ready, hasReady := em["ready"].(bool)
			if hasReady && !ready {
				continue
			}
			tr, hasTR := em["targetRef"].(map[string]any)
			if !hasTR {
				unresolved = true
				unresolvedRefs = append(unresolvedRefs, manifestRef(s)+"#missing-targetRef")
				continue
			}
			kind := stringValue(tr["kind"])
			name := stringValue(tr["name"])
			ns := stringValue(tr["namespace"])
			if ns == "" {
				ns = s.Namespace
			}
			if kind == "" || name == "" {
				unresolved = true
				unresolvedRefs = append(unresolvedRefs, manifestRef(s)+"#incomplete-targetRef")
				continue
			}
			if !strings.EqualFold(kind, "Pod") {
				unresolved = true
				unresolvedRefs = append(unresolvedRefs, ns+"/"+kind+"/"+name)
				continue
			}
			out[ns+"/"+name] = true
		}
	}
	sort.Strings(unresolvedRefs)
	return out, unresolved, unresolvedRefs
}
func setKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func findMatchingRenderedService(live manifest.Resource, rendered []manifest.Resource) (manifest.Resource, bool) {
	ns := live.Namespace
	if ns == "" {
		ns = "default"
	}
	for _, r := range rendered {
		rns := r.Namespace
		if rns == "" {
			rns = "default"
		}
		if strings.EqualFold(r.Kind, "Service") && r.Name == live.Name && rns == ns {
			return r, true
		}
	}
	return manifest.Resource{}, false
}
