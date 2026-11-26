package analyzer

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

type SelectorAnalyzer struct{}

func NewSelectorAnalyzer() *SelectorAnalyzer { return &SelectorAnalyzer{} }

func (a *SelectorAnalyzer) Name() string { return "selector-analysis" }

func (a *SelectorAnalyzer) Analyze(_ context.Context, input Input) ([]findings.Finding, []findings.CheckResult, error) {
	if input.Inventory == nil {
		return nil, []findings.CheckResult{{Name: a.Name(), Status: findings.CheckFailed, VerificationMethod: findings.VerificationStatic, Reason: "missing manifest inventory", Error: "inventory is nil"}}, nil
	}

	services, workloads := collectSelectorResources(input.Inventory.Resources)
	var findingsOut []findings.Finding

	for _, svc := range services {
		selector := serviceSelector(svc)
		svcNS := namespaceFor(svc, input.Namespace)
		if len(selector) == 0 {
			findingsOut = append(findingsOut, findings.Finding{
				RuleID: "HT-SVC-001", Title: "Service selector is empty or missing",
				Severity: findings.SeverityMedium, Category: findings.CategoryNetwork, Source: "HelmTrace",
				VerificationMethod: findings.VerificationStatic, VerificationStatus: findings.StatusConfirmed,
				EvidenceSource: evidenceSource(svc), Resource: resourceRef(svc, ""),
				Description:    "Rendered Service has an empty or missing selector. Static analysis cannot determine intended backends from label selection.",
				Evidence:       fmt.Sprintf("service=%s namespace=%s selector=%s; live Pod/EndpointSlice verification not performed", manifestRef(svc), svcNS, formatSelector(selector)),
				Recommendation: "Define an explicit spec.selector that matches intended workload pod template labels, or confirm service behavior is intentional.",
				Confidence:     findings.ConfidenceHigh,
			})
			continue
		}
		matched := matchedWorkloadsForSelector(selector, svcNS, workloads, input.Namespace)
		matchedRefs := workloadRefs(matched)

		if len(matched) == 0 {
			findingsOut = append(findingsOut, findings.Finding{
				RuleID: "HT-SVC-002", Title: "Service selector does not match rendered workloads",
				Severity: findings.SeverityMedium, Category: findings.CategoryNetwork, Source: "HelmTrace",
				VerificationMethod: findings.VerificationStatic, VerificationStatus: findings.StatusConfirmed,
				EvidenceSource: evidenceSource(svc), Resource: resourceRef(svc, ""),
				Description:    "Rendered Service selector does not match any rendered workload pod template labels in the same namespace.",
				Evidence:       fmt.Sprintf("service=%s namespace=%s selector=%s matchedWorkloads=[]; live Pod/EndpointSlice verification not performed", manifestRef(svc), svcNS, formatSelector(selector)),
				Recommendation: "Align Service spec.selector with workload pod template labels, or verify intended backend selection in a live cluster.",
				Confidence:     findings.ConfidenceHigh,
			})
		} else if len(matched) > 1 {
			findingsOut = append(findingsOut, findings.Finding{
				RuleID: "HT-SVC-003", Title: "Service selector matches multiple rendered workloads",
				Severity: findings.SeverityMedium, Category: findings.CategoryNetwork, Source: "HelmTrace",
				VerificationMethod: findings.VerificationStatic, VerificationStatus: findings.StatusConfirmed,
				EvidenceSource: evidenceSource(svc), Resource: resourceRef(svc, ""),
				Description:    "Rendered Service selector matches multiple rendered workload pod templates in the same namespace. This may indicate potential unintended Service backend selection.",
				Evidence:       fmt.Sprintf("service=%s namespace=%s selector=%s matchedWorkloads=%s; live Pod/EndpointSlice verification not performed", manifestRef(svc), svcNS, formatSelector(selector), strings.Join(matchedRefs, ", ")),
				Recommendation: "Use more specific selector labels so the Service targets only the intended workload, then verify live backends when cluster access is available.",
				Confidence:     findings.ConfidenceMedium,
			})
		}
	}

	// Overlap detection across services in same namespace sharing matched rendered workloads.
	for i := 0; i < len(services); i++ {
		for j := i + 1; j < len(services); j++ {
			aSvc, bSvc := services[i], services[j]
			aNS, bNS := namespaceFor(aSvc, input.Namespace), namespaceFor(bSvc, input.Namespace)
			if aNS != bNS {
				continue
			}
			aSel, bSel := serviceSelector(aSvc), serviceSelector(bSvc)
			if len(aSel) == 0 || len(bSel) == 0 {
				continue
			}
			shared := sharedWorkloadRefs(aSel, bSel, workloads, aNS, input.Namespace)
			if len(shared) == 0 {
				continue
			}
			// Report only when selectors overlap meaningfully (identical, subset, or one selector is broad and shared workload exists).
			if !selectorsOverlap(aSel, bSel) {
				continue
			}
			findingsOut = append(findingsOut, findings.Finding{
				RuleID: "HT-SVC-004", Title: "Service selectors overlap across rendered workloads",
				Severity: findings.SeverityLow, Category: findings.CategoryNetwork, Source: "HelmTrace",
				VerificationMethod: findings.VerificationStatic, VerificationStatus: findings.StatusInferred,
				EvidenceSource: evidenceSource(aSvc), Resource: resourceRef(aSvc, ""),
				Description:    "Two rendered Services in the same namespace have overlapping selectors that match the same rendered workload pod templates. This may indicate selector overlap or potential unintended Service backend selection.",
				Evidence:       fmt.Sprintf("serviceA=%s selectorA=%s serviceB=%s selectorB=%s namespace=%s sharedWorkloads=%s; live Pod/EndpointSlice verification not performed", manifestRef(aSvc), formatSelector(aSel), manifestRef(bSvc), formatSelector(bSel), aNS, strings.Join(shared, ", ")),
				Recommendation: "Ensure Service selectors are intentionally scoped and do not unintentionally overlap for the same workload labels.",
				Confidence:     findings.ConfidenceMedium,
			})
		}
	}

	checks := []findings.CheckResult{
		{Name: a.Name(), Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic, Reason: fmt.Sprintf("analyzed %d rendered Services and %d rendered workload pod templates", len(services), len(workloads))},
		{Name: "selector-live-backends", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Reason: "live Pod label matches and EndpointSlice backends not verified: no Kubernetes API access in static scan"},
	}
	return findingsOut, checks, nil
}

func collectSelectorResources(resources []manifest.Resource) ([]manifest.Resource, []podTemplate) {
	var services []manifest.Resource
	var workloads []podTemplate
	for _, r := range resources {
		if strings.EqualFold(r.Kind, "Service") {
			services = append(services, r)
		}
		if pt, ok := extractPodTemplate(r); ok && pt.IsWorkloadPod {
			workloads = append(workloads, pt)
		}
	}
	sort.Slice(services, func(i, j int) bool { return manifestRef(services[i]) < manifestRef(services[j]) })
	sort.Slice(workloads, func(i, j int) bool { return manifestRef(workloads[i].Resource) < manifestRef(workloads[j].Resource) })
	return services, workloads
}

func serviceSelector(svc manifest.Resource) map[string]string {
	spec, _ := svc.Raw["spec"].(map[string]any)
	if spec == nil {
		return nil
	}
	return stringMap(spec["selector"])
}

func matchedWorkloadsForSelector(selector map[string]string, svcNS string, workloads []podTemplate, defaultNS string) []podTemplate {
	var matched []podTemplate
	for _, wl := range workloads {
		wlNS := namespaceFor(wl.Resource, defaultNS)
		if wlNS != svcNS {
			continue
		}
		if selectorMatches(selector, wl.PodLabels) {
			matched = append(matched, wl)
		}
	}
	return matched
}

func workloadRefs(workloads []podTemplate) []string {
	refs := make([]string, 0, len(workloads))
	for _, wl := range workloads {
		refs = append(refs, manifestRef(wl.Resource))
	}
	sort.Strings(refs)
	return refs
}

func selectorsOverlap(a, b map[string]string) bool {
	aSubsetB := true
	for k, v := range a {
		if b[k] != v {
			aSubsetB = false
			break
		}
	}
	bSubsetA := true
	for k, v := range b {
		if a[k] != v {
			bSubsetA = false
			break
		}
	}
	return aSubsetB || bSubsetA
}

func sharedWorkloadRefs(aSel, bSel map[string]string, workloads []podTemplate, ns, defaultNS string) []string {
	var refs []string
	for _, wl := range workloads {
		wlNS := namespaceFor(wl.Resource, defaultNS)
		if wlNS != ns {
			continue
		}
		if selectorMatches(aSel, wl.PodLabels) && selectorMatches(bSel, wl.PodLabels) {
			refs = append(refs, manifestRef(wl.Resource))
		}
	}
	sort.Strings(refs)
	return refs
}
