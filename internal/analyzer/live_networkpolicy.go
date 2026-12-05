package analyzer

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
	"k8s.io/apimachinery/pkg/labels"
)

// LiveNetworkPolicyAnalyzer evaluates NetworkPolicy coverage against the actual
// live Pods and NetworkPolicies read from the Kubernetes API.
//
// Kubernetes API data proves which policies are declared and which Pods exist.
// It does not prove that a CNI enforces them: findings describe declared
// coverage only, and a separate check states that enforcement was not verified.
type LiveNetworkPolicyAnalyzer struct{}

func NewLiveNetworkPolicyAnalyzer() *LiveNetworkPolicyAnalyzer { return &LiveNetworkPolicyAnalyzer{} }

func (a *LiveNetworkPolicyAnalyzer) Name() string { return "live-networkpolicy-analysis" }

func (a *LiveNetworkPolicyAnalyzer) Analyze(_ context.Context, input Input) ([]findings.Finding, []findings.CheckResult, error) {
	allLive := input.LiveAllResources
	if len(allLive) == 0 && input.LiveInventory != nil {
		allLive = input.LiveInventory.Resources
	}
	if len(allLive) == 0 {
		return nil, []findings.CheckResult{{
			Name: a.Name(), Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI,
			Reason: "live NetworkPolicy analysis not performed: no live Kubernetes inventory was collected",
		}}, nil
	}

	podStatus, podKnown := collectionStatusForKind(input.LiveChecks, "Pod")
	npStatus, npKnown := collectionStatusForKind(input.LiveChecks, "NetworkPolicy")
	if !podKnown || podStatus != findings.CheckCompleted {
		return nil, []findings.CheckResult{{
			Name: a.Name(), Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI,
			Reason: fmt.Sprintf("live NetworkPolicy analysis incomplete: live Pod collection status=%s; policy coverage cannot be evaluated", statusOrUnknown(podKnown, podStatus)),
		}}, nil
	}
	if !npKnown || npStatus != findings.CheckCompleted {
		return nil, []findings.CheckResult{{
			Name: a.Name(), Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI,
			Reason: fmt.Sprintf("live NetworkPolicy coverage not evaluated: live NetworkPolicy collection status=%s; absence of a policy cannot be concluded from a failed or partial collection", statusOrUnknown(npKnown, npStatus)),
		}}, nil
	}

	allPods := liveNetworkPolicyPods(allLive)
	policies := collectNetworkPolicies(allLive)
	liveNamespaces := collectLiveNamespaces(allLive)
	nsStatus, nsKnown := collectionStatusForKind(input.LiveChecks, "Namespace")
	namespacesResolved := nsKnown && nsStatus == findings.CheckCompleted
	analysisPods := allPods
	scopedPolicies := policies
	if release := strings.TrimSpace(input.ReleaseName); release != "" {
		analysisPods = filterPodsForRelease(allPods, release, allLive)
		scopedPolicies = filterPoliciesForRelease(policies, release)
	}

	var out []findings.Finding

	// --- Policy level findings (release-scoped when a release is requested) ---
	podsByNS := map[string][]podTarget{}
	for _, p := range allPods {
		podsByNS[p.Namespace] = append(podsByNS[p.Namespace], p)
	}
	for _, np := range scopedPolicies {
		ns := namespaceFor(np.Resource, input.Namespace)
		if np.SelectorErr != nil {
			out = append(out, findings.Finding{
				RuleID: "HT-NETPOL-002", Title: "Live NetworkPolicy podSelector is invalid",
				Severity: findings.SeverityMedium, Category: findings.CategoryNetwork, Source: "HelmTrace",
				VerificationMethod: findings.VerificationKubernetesAPI, VerificationStatus: findings.StatusInferred,
				EvidenceSource: findings.EvidenceSource{Type: "kubernetes-api", Reference: manifestRef(np.Resource)},
				Resource:       resourceRef(np.Resource, ""),
				Description:    "A live NetworkPolicy podSelector could not be parsed by HelmTrace; declared coverage cannot be determined reliably. The API server may have accepted selector syntax HelmTrace does not model.",
				Evidence:       fmt.Sprintf("networkPolicy=%s namespace=%s podSelector=%s error=%s collection=kubernetes-api", manifestRef(np.Resource), ns, selectorString(np.Selector), np.SelectorErr.Error()),
				Recommendation: "Review the live NetworkPolicy selector syntax and its intended Pod coverage.",
				Confidence:     findings.ConfidenceMedium,
			})
			continue
		}
		matched := 0
		for _, p := range podsByNS[ns] {
			if np.Selector.Matches(labels.Set(p.Labels)) {
				matched++
			}
		}
		if matched == 0 {
			out = append(out, findings.Finding{
				RuleID: "HT-NETPOL-002", Title: "Live NetworkPolicy selects no live Pods",
				Severity: findings.SeverityLow, Category: findings.CategoryNetwork, Source: "HelmTrace",
				VerificationMethod: findings.VerificationKubernetesAPI, VerificationStatus: findings.StatusConfirmed,
				EvidenceSource: findings.EvidenceSource{Type: "kubernetes-api", Reference: manifestRef(np.Resource)},
				Resource:       resourceRef(np.Resource, ""),
				Description:    "A live NetworkPolicy in this namespace selects no live Pod. The policy is inert for the current Pod set. This is a Kubernetes API observation of declared state, not a statement about CNI enforcement.",
				Evidence:       fmt.Sprintf("networkPolicy=%s namespace=%s podSelector=%s matchedLivePods=0 policyTypes=%s collection=kubernetes-api", manifestRef(np.Resource), ns, selectorString(np.Selector), strings.Join(np.PolicyTypes, "|")),
				Recommendation: "Confirm the policy selector matches the intended live workload labels, or remove the unused policy.",
				Confidence:     findings.ConfidenceHigh,
			})
			continue
		}
		if prob := policyRuleProblems(np); len(prob) > 0 {
			out = append(out, findings.Finding{
				RuleID: "HT-NETPOL-006", Title: "Live NetworkPolicy rule contains an invalid IPBlock or port specification",
				Severity: findings.SeverityMedium, Category: findings.CategoryNetwork, Source: "HelmTrace",
				VerificationMethod: findings.VerificationKubernetesAPI, VerificationStatus: findings.StatusConfirmed,
				EvidenceSource: findings.EvidenceSource{Type: "kubernetes-api", Reference: manifestRef(np.Resource)},
				Resource:       resourceRef(np.Resource, ""),
				Description:    "A live NetworkPolicy contains an ipBlock CIDR/except value or a port/protocol value that is not valid Kubernetes syntax. Its effective scope cannot be determined.",
				Evidence:       fmt.Sprintf("networkPolicy=%s namespace=%s problems=%s collection=kubernetes-api", manifestRef(np.Resource), ns, strings.Join(prob, "; ")),
				Recommendation: "Correct the reported ipBlock/port values in the live policy and confirm the intended rule scope.",
				Confidence:     findings.ConfidenceHigh,
			})
		}
		if unres, noMatch := policyNamespacePeerIssuesLive(np, liveNamespaces, namespacesResolved); len(unres) > 0 {
			out = append(out, findings.Finding{
				RuleID: "HT-NETPOL-005", Title: "Live NetworkPolicy peer namespaceSelector cannot be resolved from collected data",
				Severity: findings.SeverityInfo, Category: findings.CategoryNetwork, Source: "HelmTrace",
				VerificationMethod: findings.VerificationKubernetesAPI, VerificationStatus: findings.StatusNotVerified,
				EvidenceSource: findings.EvidenceSource{Type: "kubernetes-api", Reference: manifestRef(np.Resource)},
				Resource:       resourceRef(np.Resource, ""),
				Description:    "A peer uses namespaceSelector, but live Namespace label data was not collected, so HelmTrace cannot determine which namespaces the selector currently matches. Peer scope is not verified.",
				Evidence:       fmt.Sprintf("networkPolicy=%s namespace=%s unresolvedPeers=%s namespaceCollection=%s liveNamespaces=%d", manifestRef(np.Resource), ns, strings.Join(unres, "; "), statusOrUnknown(nsKnown, nsStatus), len(liveNamespaces)),
				Recommendation: "Grant read access to Namespace objects (kubectl get ns --show-labels) or verify the namespace labels manually and confirm the intended peer scope.",
				Confidence:     findings.ConfidenceMedium,
			})
		} else if len(noMatch) > 0 {
			out = append(out, findings.Finding{
				RuleID: "HT-NETPOL-005", Title: "Live NetworkPolicy peer namespaceSelector matches no live namespaces",
				Severity: findings.SeverityInfo, Category: findings.CategoryNetwork, Source: "HelmTrace",
				VerificationMethod: findings.VerificationKubernetesAPI, VerificationStatus: findings.StatusConfirmed,
				EvidenceSource: findings.EvidenceSource{Type: "kubernetes-api", Reference: manifestRef(np.Resource)},
				Resource:       resourceRef(np.Resource, ""),
				Description:    "A peer uses namespaceSelector, and live Namespace labels were collected, but the selector matches no live namespace. The peer currently allows no traffic from or to the selected namespaces. This is a Kubernetes API observation of namespace labels, not proof of CNI enforcement.",
				Evidence:       fmt.Sprintf("networkPolicy=%s namespace=%s unmatchedPeers=%s namespaceCollection=%s liveNamespaces=%d", manifestRef(np.Resource), ns, strings.Join(noMatch, "; "), statusOrUnknown(nsKnown, nsStatus), len(liveNamespaces)),
				Recommendation: "Confirm the intended peer namespace labels, or update the selector if the policy should match an existing namespace.",
				Confidence:     findings.ConfidenceMedium,
			})
		}
	}

	// --- Per live Pod direction coverage -------------------------------------
	for _, p := range analysisPods {
		applicable := applicablePolicies(p, policies, input.Namespace)
		owner := podOwnerLabel(p.Resource)
		if len(applicable) == 0 {
			out = append(out, findings.Finding{
				RuleID: "HT-NETPOL-001", Title: "Live Pod has no applicable NetworkPolicy",
				Severity: findings.SeverityLow, Category: findings.CategoryNetwork, Source: "HelmTrace",
				VerificationMethod: findings.VerificationKubernetesAPI, VerificationStatus: findings.StatusConfirmed,
				EvidenceSource: findings.EvidenceSource{Type: "kubernetes-api", Reference: manifestRef(p.Resource)},
				Resource:       resourceRef(p.Resource, ""),
				Description:    "No live NetworkPolicy in this namespace selects this Pod, so no policy is declared for it. In Kubernetes, Pods are fully allowed unless a policy selects them. This states declared policy coverage; CNI enforcement is not verified.",
				Evidence:       fmt.Sprintf("pod=%s namespace=%s workload=%s podLabels=%s applicablePolicies=[] ingressIsolated=false egressIsolated=false semantics=no-selected-policy-means-no-declared-isolation collection=kubernetes-api", manifestRef(p.Resource), p.Namespace, owner, formatSelector(p.Labels)),
				Recommendation: "Define NetworkPolicy resources that explicitly allow required ingress/egress for this workload. HelmTrace does not verify CNI dataplane enforcement or ingest network-flow/packet-drop telemetry, so actual enforcement must be confirmed with independent connectivity testing or external tooling.",
				Confidence:     findings.ConfidenceHigh,
			})
			continue
		}
		coverage := directionCoverage(applicable)
		for _, dir := range []string{directionIngress, directionEgress} {
			c := coverage[dir]
			if !c.Selected {
				continue
			}
			names := coverageNames(applicable, dir)
			if !c.Declared {
				out = append(out, findings.Finding{
					RuleID: "HT-NETPOL-003", Title: "Live Pod has no NetworkPolicy isolation for " + strings.ToLower(dir),
					Severity: findings.SeverityLow, Category: findings.CategoryNetwork, Source: "HelmTrace",
					VerificationMethod: findings.VerificationKubernetesAPI, VerificationStatus: findings.StatusConfirmed,
					EvidenceSource: findings.EvidenceSource{Type: "kubernetes-api", Reference: manifestRef(p.Resource)},
					Resource:       resourceRef(p.Resource, ""),
					Description:    fmt.Sprintf("Live NetworkPolicies select this Pod, but none lists %s in spec.policyTypes, so no isolation is declared for %s traffic. This is declared policy state from the Kubernetes API; CNI enforcement is not verified.", dir, strings.ToLower(dir)),
					Evidence:       fmt.Sprintf("pod=%s namespace=%s workload=%s podLabels=%s applicablePolicies=%s ingressIsolated=%t egressIsolated=%t direction=%s policyTypesDeclared=%t collection=kubernetes-api", manifestRef(p.Resource), p.Namespace, owner, formatSelector(p.Labels), strings.Join(names, ", "), coverage[directionIngress].Isolated, coverage[directionEgress].Isolated, dir, c.Declared),
					Recommendation: "Add " + dir + " to spec.policyTypes (plus rules, or no rules to deny all) on a live policy selecting this Pod if isolation is intended. HelmTrace does not verify CNI dataplane enforcement; confirm the effective policy with independent connectivity testing or external tooling.",
					Confidence:     findings.ConfidenceHigh,
				})
				continue
			}
			if c.AllowAll {
				out = append(out, findings.Finding{
					RuleID: "HT-NETPOL-004", Title: "Live NetworkPolicy permits all " + strings.ToLower(dir) + " peers for this Pod",
					Severity: findings.SeverityInfo, Category: findings.CategoryNetwork, Source: "HelmTrace",
					VerificationMethod: findings.VerificationKubernetesAPI, VerificationStatus: findings.StatusConfirmed,
					EvidenceSource: findings.EvidenceSource{Type: "kubernetes-api", Reference: manifestRef(p.Resource)},
					Resource:       resourceRef(p.Resource, ""),
					Description:    fmt.Sprintf("An applicable live policy declares %s with an empty peer list and empty port list, which matches all peers on all ports. A policy being present does not by itself mean the direction is restricted.", dir),
					Evidence:       fmt.Sprintf("pod=%s namespace=%s workload=%s podLabels=%s applicablePolicies=%s direction=%s allowAllRules=%s semantics=empty-peer-and-port-list-allows-all-peers-on-all-ports collection=kubernetes-api", manifestRef(p.Resource), p.Namespace, owner, formatSelector(p.Labels), strings.Join(names, ", "), dir, strings.Join(c.AllowAllRules, ", ")),
					Recommendation: "Restrict the rule's from/to peers and ports if the direction should be limited; otherwise document the intentional allow-all.",
					Confidence:     findings.ConfidenceHigh,
				})
			}
		}
	}

	sortFindingsByIDAndRef(out)

	namespaceNote := fmt.Sprintf("namespace labels not collected (%s)", statusOrUnknown(nsKnown, nsStatus))
	if namespacesResolved {
		namespaceNote = fmt.Sprintf("resolved namespace peers against %d live namespaces", len(liveNamespaces))
	}
	checks := []findings.CheckResult{
		{Name: a.Name(), Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI, Reason: fmt.Sprintf("evaluated %d live NetworkPolicies against %d live Pods (%d in analysis scope); %s; declared policy coverage only", len(scopedPolicies), len(allPods), len(analysisPods), namespaceNote)},
		{Name: "live-networkpolicy-enforcement", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Required: false, Reason: "NetworkPolicy enforcement on the CNI dataplane was not verified: declared NetworkPolicies, Pod selection, and declared ingress/egress isolation were evaluated from the Kubernetes API, but the packet path is not observable through the API. HelmTrace does not implement network-flow or packet-drop evidence ingestion, so this is an analysis-mode limitation, not a failed check."},
	}
	return out, checks, nil
}

func liveNetworkPolicyPods(resources []manifest.Resource) []podTarget {
	var out []podTarget
	for _, r := range resources {
		if !strings.EqualFold(r.Kind, "Pod") {
			continue
		}
		ns := r.Namespace
		if ns == "" {
			ns = "default"
		}
		lbl := r.Labels
		if lbl == nil {
			lbl = map[string]string{}
		}
		out = append(out, podTarget{Resource: r, Namespace: ns, Labels: lbl})
	}
	sort.Slice(out, func(i, j int) bool { return manifestRef(out[i].Resource) < manifestRef(out[j].Resource) })
	return out
}

func collectLiveNamespaces(resources []manifest.Resource) []manifest.Resource {
	var out []manifest.Resource
	for _, r := range resources {
		if strings.EqualFold(r.Kind, "Namespace") {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func filterPodsForRelease(pods []podTarget, releaseName string, resources []manifest.Resource) []podTarget {
	index := buildLiveOwnerIndex(resources)
	var out []podTarget
	for _, p := range pods {
		pod := livePod{
			Namespace:   p.Namespace,
			Name:        p.Resource.Name,
			Labels:      p.Resource.Labels,
			Annotations: p.Resource.Annotations,
			UID:         resourceUID(p.Resource),
			OwnerRefs:   resourceOwnerRefs(p.Resource),
		}
		own := resolvePodOwnership(pod, releaseName, index)
		if own.Confidence == manifest.OwnershipStrong {
			out = append(out, p)
		}
	}
	return out
}

func filterPoliciesForRelease(policies []netpol, releaseName string) []netpol {
	var out []netpol
	for _, np := range policies {
		own := kubernetesReleaseOwnership(np.Resource, releaseName)
		if own.Confidence == manifest.OwnershipStrong {
			out = append(out, np)
		}
	}
	return out
}

// policyNamespacePeerIssuesLive reports peers whose namespaceSelector cannot be
// resolved (labels not collected) or that match no live namespace (labels were
// collected). An empty namespaceSelector matches every namespace and is always
// resolved.
func policyNamespacePeerIssuesLive(np netpol, namespaces []manifest.Resource, resolved bool) (unresolved, noMatch []string) {
	seenUnresolved := map[string]bool{}
	seenNoMatch := map[string]bool{}
	for _, dir := range []string{directionIngress, directionEgress} {
		for i, r := range np.Rules[dir] {
			for j, peer := range r.Peers {
				if !peer.HasNamespaceSelector || peer.SelectorErr != nil {
					continue
				}
				if peer.NamespaceSelector != nil && peer.NamespaceSelector.Empty() {
					continue
				}
				key := fmt.Sprintf("%s rule[%d] peer[%d] namespaceSelector=%s", dir, i, j, selectorString(peer.NamespaceSelector))
				if !resolved {
					if !seenUnresolved[key] {
						seenUnresolved[key] = true
						unresolved = append(unresolved, key)
					}
					continue
				}
				matched := false
				for _, ns := range namespaces {
					if peer.NamespaceSelector.Matches(labels.Set(ns.Labels)) {
						matched = true
						break
					}
				}
				if !matched && !seenNoMatch[key] {
					seenNoMatch[key] = true
					noMatch = append(noMatch, key)
				}
			}
		}
	}
	sort.Strings(unresolved)
	sort.Strings(noMatch)
	return unresolved, noMatch
}

func podOwnerLabel(r manifest.Resource) string {
	meta, _ := r.Raw["metadata"].(map[string]any)
	if owners, ok := meta["ownerReferences"].([]any); ok && len(owners) > 0 {
		if om, ok := owners[0].(map[string]any); ok {
			kind := stringValue(om["kind"])
			name := stringValue(om["name"])
			if kind != "" && name != "" {
				return kind + "/" + name
			}
		}
	}
	return "Pod/" + r.Name
}
