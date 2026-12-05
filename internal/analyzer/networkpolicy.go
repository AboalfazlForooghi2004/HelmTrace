package analyzer

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

type NetworkPolicyAnalyzer struct{}

func NewNetworkPolicyAnalyzer() *NetworkPolicyAnalyzer { return &NetworkPolicyAnalyzer{} }

func (a *NetworkPolicyAnalyzer) Name() string { return "networkpolicy-analysis" }

const (
	directionIngress = "Ingress"
	directionEgress  = "Egress"
)

// Analyze performs static NetworkPolicy semantics analysis.
//
// Kubernetes NetworkPolicy semantics honored here:
//   - A NetworkPolicy selects pods in its own namespace only. An empty podSelector
//     selects every pod in the namespace.
//   - Isolation is direction specific: a pod is isolated for a direction only when
//     at least one applied policy lists that direction in spec.policyTypes.
//   - When policyTypes is omitted, Ingress is always applied and Egress is applied
//     only when the policy declares egress rules.
//   - A direction covered by policyTypes but with no rules (or an empty rule array)
//     denies all traffic in that direction.
//   - A rule with an empty/missing peer list allows ALL peers; a rule with an empty
//     or missing port list allows ALL ports. Peers within one rule are OR-ed.
//   - Within a single peer, namespaceSelector and podSelector are AND-ed. Separate
//     entries in a peer array are OR-ed. ipBlock may not be combined with the other
//     peer fields in the same entry.
//   - Multiple policies selecting the same pod are UNION-ed (a peer allowed by any
//     policy is allowed).
//
// This is static policy analysis only. It never claims that traffic is actually
// blocked: CNI enforcement, live namespace labels and runtime connectivity are
// not verified here.
func (a *NetworkPolicyAnalyzer) Analyze(_ context.Context, input Input) ([]findings.Finding, []findings.CheckResult, error) {
	if input.Inventory == nil {
		return nil, []findings.CheckResult{{Name: a.Name(), Status: findings.CheckFailed, VerificationMethod: findings.VerificationStatic, Reason: "missing manifest inventory", Error: "inventory is nil"}}, nil
	}

	pods := workloadPodTargets(input.Inventory.Resources, input.Namespace)
	policies := collectNetworkPolicies(input.Inventory.Resources)
	namespaces := collectRenderedNamespaces(input.Inventory.Resources)

	byNSPods := map[string][]podTarget{}
	for _, p := range pods {
		byNSPods[p.Namespace] = append(byNSPods[p.Namespace], p)
	}

	var out []findings.Finding

	// --- Policy level findings -----------------------------------------------
	for _, np := range policies {
		ns := namespaceFor(np.Resource, input.Namespace)
		if np.SelectorErr != nil {
			out = append(out, findings.Finding{
				RuleID: "HT-NETPOL-002", Title: "NetworkPolicy podSelector is invalid",
				Severity: findings.SeverityMedium, Category: findings.CategoryNetwork, Source: "HelmTrace",
				VerificationMethod: findings.VerificationStatic, VerificationStatus: findings.StatusInferred,
				EvidenceSource: evidenceSource(np.Resource), Resource: resourceRef(np.Resource, ""),
				Description:    "NetworkPolicy podSelector could not be parsed; static policy coverage cannot be determined reliably. Kubernetes rejects invalid label selectors, so the rendered policy may not apply as written.",
				Evidence:       fmt.Sprintf("networkPolicy=%s namespace=%s podSelector=%s error=%s", manifestRef(np.Resource), ns, selectorString(np.Selector), np.SelectorErr.Error()),
				Recommendation: "Fix NetworkPolicy podSelector syntax (matchLabels/matchExpressions) and re-run the scan.",
				Confidence:     findings.ConfidenceMedium,
			})
			continue
		}
		matched := 0
		for _, p := range byNSPods[ns] {
			if np.Selector.Matches(labels.Set(p.Labels)) {
				matched++
			}
		}
		if matched == 0 {
			out = append(out, findings.Finding{
				RuleID: "HT-NETPOL-002", Title: "NetworkPolicy selects no rendered workloads",
				Severity: findings.SeverityLow, Category: findings.CategoryNetwork, Source: "HelmTrace",
				VerificationMethod: findings.VerificationStatic, VerificationStatus: findings.StatusConfirmed,
				EvidenceSource: evidenceSource(np.Resource), Resource: resourceRef(np.Resource, ""),
				Description:    "Rendered NetworkPolicy podSelector matches no rendered workload pod templates in the same namespace. The policy is inert with respect to the rendered workload set. Static manifest analysis only.",
				Evidence:       fmt.Sprintf("networkPolicy=%s namespace=%s podSelector=%s matchedWorkloads=0 policyTypes=%s semantics=empty-or-unmatched-selector-selects-no-pods", manifestRef(np.Resource), ns, selectorString(np.Selector), strings.Join(np.PolicyTypes, "|")),
				Recommendation: "Verify podSelector labels match intended workload pod template labels in the same namespace.",
				Confidence:     findings.ConfidenceHigh,
			})
			continue
		}
		// Rule syntax problems (ipBlock / ports) reported per policy.
		if prob := policyRuleProblems(np); len(prob) > 0 {
			out = append(out, findings.Finding{
				RuleID: "HT-NETPOL-006", Title: "NetworkPolicy rule contains an invalid IPBlock or port specification",
				Severity: findings.SeverityMedium, Category: findings.CategoryNetwork, Source: "HelmTrace",
				VerificationMethod: findings.VerificationStatic, VerificationStatus: findings.StatusConfirmed,
				EvidenceSource: evidenceSource(np.Resource), Resource: resourceRef(np.Resource, ""),
				Description:    "One or more NetworkPolicy rules contain an ipBlock CIDR/except value or a port/protocol value that is not valid Kubernetes syntax. The API server would reject or silently ignore parts of this policy, so its effective scope cannot be determined.",
				Evidence:       fmt.Sprintf("networkPolicy=%s namespace=%s problems=%s", manifestRef(np.Resource), ns, strings.Join(prob, "; ")),
				Recommendation: "Correct the reported ipBlock/port values so the policy applies as intended, then re-run the scan.",
				Confidence:     findings.ConfidenceHigh,
			})
		}
		// Peer namespace selectors that reference namespaces we cannot resolve statically.
		if unres := policyUnresolvableNamespacePeers(np, namespaces); len(unres) > 0 {
			out = append(out, findings.Finding{
				RuleID: "HT-NETPOL-005", Title: "NetworkPolicy peer namespaceSelector cannot be resolved from rendered manifests",
				Severity: findings.SeverityInfo, Category: findings.CategoryNetwork, Source: "HelmTrace",
				VerificationMethod: findings.VerificationStatic, VerificationStatus: findings.StatusNotVerified,
				EvidenceSource: evidenceSource(np.Resource), Resource: resourceRef(np.Resource, ""),
				Description:    "A peer uses namespaceSelector, but HelmTrace could not resolve the referenced namespace labels from rendered manifests (no matching rendered Namespace object, or no Namespace objects were rendered). Namespace labels are cluster state; static analysis cannot confirm which namespaces the selector matches.",
				Evidence:       fmt.Sprintf("networkPolicy=%s namespace=%s unresolvedPeers=%s renderedNamespaces=%d", manifestRef(np.Resource), ns, strings.Join(unres, "; "), len(namespaces)),
				Recommendation: "Verify namespace labels in the live cluster (kubectl get ns --show-labels) and confirm the intended peer scope, or render Namespace manifests with the chart.",
				Confidence:     findings.ConfidenceMedium,
			})
		}
	}

	// --- Per workload direction coverage --------------------------------------
	for _, p := range pods {
		applicable := applicablePolicies(p, policies, input.Namespace)
		if len(applicable) == 0 {
			out = append(out, findings.Finding{
				RuleID: "HT-NETPOL-001", Title: "Workload has no applicable rendered NetworkPolicy",
				Severity: findings.SeverityLow, Category: findings.CategoryNetwork, Source: "HelmTrace",
				VerificationMethod: findings.VerificationStatic, VerificationStatus: findings.StatusConfirmed,
				EvidenceSource: evidenceSource(p.Resource), Resource: resourceRef(p.Resource, ""),
				Description:    "No rendered NetworkPolicy selects this workload pod template in the same namespace, so the pod is not isolated by any declared policy. In Kubernetes, pods are fully allowed unless a policy selects them. This is a static hardening observation; it does not prove traffic exposure or CNI enforcement behavior.",
				Evidence:       fmt.Sprintf("workload=%s namespace=%s podLabels=%s applicablePolicies=[] ingressIsolated=false egressIsolated=false semantics=no-selected-policy-means-no-isolation", manifestRef(p.Resource), p.Namespace, formatSelector(p.Labels)),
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
					RuleID: "HT-NETPOL-003", Title: "Workload has no rendered NetworkPolicy isolation for " + strings.ToLower(dir),
					Severity: findings.SeverityLow, Category: findings.CategoryNetwork, Source: "HelmTrace",
					VerificationMethod: findings.VerificationStatic, VerificationStatus: findings.StatusConfirmed,
					EvidenceSource: evidenceSource(p.Resource), Resource: resourceRef(p.Resource, ""),
					Description:    fmt.Sprintf("Rendered NetworkPolicies select this workload, but none lists %s in spec.policyTypes, so the pod is not isolated for %s traffic. Kubernetes applies a policy to a direction only when that direction is listed in policyTypes (or defaulted into it). Static manifest analysis only.", dir, strings.ToLower(dir)),
					Evidence:       fmt.Sprintf("workload=%s namespace=%s podLabels=%s applicablePolicies=%s ingressIsolated=%t egressIsolated=%t direction=%s policyTypesDeclared=%t semantics=direction-isolation-requires-policyTypes-entry", manifestRef(p.Resource), p.Namespace, formatSelector(p.Labels), strings.Join(names, ","), coverage[directionIngress].Isolated, coverage[directionEgress].Isolated, dir, c.Declared),
					Recommendation: "Add " + dir + " to spec.policyTypes (plus rules, or no rules to deny all) on a policy selecting this workload if isolation is intended. HelmTrace does not verify CNI dataplane enforcement; confirm the effective policy with independent connectivity testing or external tooling.",
					Confidence:     findings.ConfidenceHigh,
				})
				continue
			}
			if c.AllowAll {
				out = append(out, findings.Finding{
					RuleID: "HT-NETPOL-004", Title: "NetworkPolicy permits all " + strings.ToLower(dir) + " peers for this workload",
					Severity: findings.SeverityInfo, Category: findings.CategoryNetwork, Source: "HelmTrace",
					VerificationMethod: findings.VerificationStatic, VerificationStatus: findings.StatusConfirmed,
					EvidenceSource: evidenceSource(p.Resource), Resource: resourceRef(p.Resource, ""),
					Description:    fmt.Sprintf("An applicable policy declares %s and contains a rule with an empty peer list and an empty port list. Per Kubernetes semantics that rule matches all peers on all ports, so the direction is effectively unrestricted for this workload even though a policy is present. Presence of a policy does not by itself mean the direction is isolated.", dir),
					Evidence:       fmt.Sprintf("workload=%s namespace=%s podLabels=%s applicablePolicies=%s direction=%s allowAllRules=%s semantics=empty-peer-and-port-list-allows-all-peers-on-all-ports", manifestRef(p.Resource), p.Namespace, formatSelector(p.Labels), strings.Join(names, ","), dir, strings.Join(c.AllowAllRules, ",")),
					Recommendation: "Restrict the rule's from/to peers and/or ports if the direction should be limited; otherwise document the intentional allow-all.",
					Confidence:     findings.ConfidenceHigh,
				})
			}
		}
	}

	sortFindingsByIDAndRef(out)

	checks := []findings.CheckResult{{
		Name: a.Name(), Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic,
		Reason: fmt.Sprintf("analyzed %d rendered workload pod templates and %d rendered NetworkPolicies (static policy analysis; CNI enforcement and live namespace labels not verified)", len(pods), len(policies)),
	}}
	return out, checks, nil
}

func sortFindingsByIDAndRef(in []findings.Finding) {
	sort.Slice(in, func(i, j int) bool {
		if in[i].RuleID != in[j].RuleID {
			return in[i].RuleID < in[j].RuleID
		}
		return manifestRefFromFinding(in[i].Resource) < manifestRefFromFinding(in[j].Resource)
	})
}

type podTarget struct {
	Resource  manifest.Resource
	Namespace string
	Labels    map[string]string
}

// netpolPort is a parsed NetworkPolicy port.
//
// Kubernetes allows a single port (integer or named port) plus an optional
// endPort to express an inclusive range. A dash-formatted string such as
// "8000-8010" is NOT valid: it is parsed as a port name and fails name validation.
type netpolPort struct {
	Protocol string
	Port     string // "" means all ports
	EndPort  int    // 0 means no upper bound / single port
	Invalid  string // non-empty when the spec is not valid
	Raw      string
}

// ipBlock is a parsed ipBlock peer.
type ipBlock struct {
	CIDR    string
	Except  []string
	Raw     string
	Invalid string // non-empty when CIDR/except failed validation
}

// netpolPeer is a parsed peer entry. namespaceSelector and podSelector are AND-ed;
// separate peer entries are OR-ed by the caller.
type netpolPeer struct {
	PodSelector          labels.Selector
	NamespaceSelector    labels.Selector
	HasPodSelector       bool
	HasNamespaceSelector bool
	IPBlock              *ipBlock
	SelectorErr          error
	Raw                  string
}

// unrestricted reports whether the peer places no constraint at all (all sources/targets).
func (p netpolPeer) unrestricted() bool {
	return !p.HasPodSelector && !p.HasNamespaceSelector && p.IPBlock == nil && p.SelectorErr == nil
}

// netpolRule is a parsed ingress/egress rule.
type netpolRule struct {
	Peers         []netpolPeer
	Ports         []netpolPort
	PeersExplicit bool // field present (kept for diagnostics)
	PortsExplicit bool
	Raw           string
}

// allowAll reports whether this rule allows every peer on every ports.
//
// Kubernetes API reference: an empty or missing peer list matches all sources,
// and an empty or missing port list matches all ports. Because peers within a
// rule are OR-ed, a single unrestricted peer makes the whole peer list
// unrestricted.
func (r netpolRule) allowAll() bool {
	if len(r.Ports) > 0 {
		return false
	}
	if len(r.Peers) == 0 {
		return true
	}
	for _, p := range r.Peers {
		if p.unrestricted() {
			return true
		}
	}
	return false
}

// restricted reports whether this rule constrains peers or ports.
func (r netpolRule) restricted() bool { return !r.allowAll() }

type netpol struct {
	Resource    manifest.Resource
	RawSelector map[string]any
	Selector    labels.Selector
	SelectorErr error
	PolicyTypes []string
	// Rules are parsed per direction; Has<Dir>Field records whether the field was present.
	Rules    map[string][]netpolRule
	HasRules map[string]bool
	RawSpec  map[string]any
}

func (n netpol) hasDirection(dir string) bool {
	for _, pt := range n.PolicyTypes {
		if strings.EqualFold(pt, dir) {
			return true
		}
	}
	return false
}

// directionAllowAll returns names of allow-all rules for a direction.
func (n netpol) allowAllRuleNames(dir string) []string {
	var out []string
	for i, r := range n.Rules[dir] {
		if r.allowAll() {
			out = append(out, fmt.Sprintf("%s#%d", manifestRef(n.Resource), i))
		}
	}
	return out
}

func workloadPodTargets(resources []manifest.Resource, defaultNS string) []podTarget {
	var out []podTarget
	for _, r := range resources {
		pt, ok := extractPodTemplate(r)
		if !ok || !pt.IsWorkloadPod {
			continue
		}
		ns := namespaceFor(r, defaultNS)
		lbl := pt.PodLabels
		if lbl == nil {
			lbl = map[string]string{}
		}
		out = append(out, podTarget{Resource: r, Namespace: ns, Labels: lbl})
	}
	sort.Slice(out, func(i, j int) bool { return manifestRef(out[i].Resource) < manifestRef(out[j].Resource) })
	return out
}

func collectRenderedNamespaces(resources []manifest.Resource) []manifest.Resource {
	var out []manifest.Resource
	for _, r := range resources {
		if strings.EqualFold(r.Kind, "Namespace") {
			out = append(out, r)
		}
	}
	return out
}

func collectNetworkPolicies(resources []manifest.Resource) []netpol {
	var out []netpol
	for _, r := range resources {
		if !strings.EqualFold(r.Kind, "NetworkPolicy") {
			continue
		}
		spec, _ := r.Raw["spec"].(map[string]any)
		if spec == nil {
			spec = map[string]any{}
		}
		rawSel, _ := spec["podSelector"].(map[string]any)
		sel, selErr := selectorFromMap(rawSel)

		var policyTypes []string
		if pts, ok := spec["policyTypes"].([]any); ok {
			for _, p := range pts {
				if s, ok := p.(string); ok && strings.TrimSpace(s) != "" {
					policyTypes = append(policyTypes, canonicalDirection(s))
				}
			}
		}
		ingress, ingressPresent := ingressRules(spec)
		egress, egressPresent := egressRules(spec)
		// Kubernetes defaulting when policyTypes is omitted: Ingress always applies;
		// Egress applies only when the policy declares egress rules.
		if len(policyTypes) == 0 {
			policyTypes = append(policyTypes, directionIngress)
			if len(egress) > 0 {
				policyTypes = append(policyTypes, directionEgress)
			}
		}

		np := netpol{
			Resource: r, RawSelector: rawSel, Selector: sel, SelectorErr: selErr,
			PolicyTypes: policyTypes, RawSpec: spec,
			Rules: map[string][]netpolRule{}, HasRules: map[string]bool{},
		}
		np.Rules[directionIngress], np.HasRules[directionIngress] = parseRules(ingress, ingressPresent, "from")
		np.Rules[directionEgress], np.HasRules[directionEgress] = parseRules(egress, egressPresent, "to")
		out = append(out, np)
	}
	sort.Slice(out, func(i, j int) bool { return manifestRef(out[i].Resource) < manifestRef(out[j].Resource) })
	return out
}

func canonicalDirection(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "ingress":
		return directionIngress
	case "egress":
		return directionEgress
	default:
		return strings.TrimSpace(s)
	}
}

// ingressRules returns the ingress rule array and whether the spec field was present.
func ingressRules(spec map[string]any) ([]any, bool) {
	v, present := spec["ingress"]
	if !present {
		return nil, false
	}
	list, _ := v.([]any)
	return list, true
}

func egressRules(spec map[string]any) ([]any, bool) {
	v, present := spec["egress"]
	if !present {
		return nil, false
	}
	list, _ := v.([]any)
	return list, true
}

func parseRules(raw []any, present bool, peerKey string) ([]netpolRule, bool) {
	var out []netpolRule
	for _, item := range raw {
		m, ok := item.(map[string]any)
		if !ok {
			m = map[string]any{}
		}
		r := netpolRule{Raw: fmt.Sprintf("%v", m)}
		if peers, hasPeers := m[peerKey]; hasPeers {
			r.PeersExplicit = true
			if pl, ok := peers.([]any); ok {
				for _, pm := range pl {
					pmMap, _ := pm.(map[string]any)
					r.Peers = append(r.Peers, parsePeer(pmMap))
				}
			}
		}
		if ports, hasPorts := m["ports"]; hasPorts {
			r.PortsExplicit = true
			if plist, ok := ports.([]any); ok {
				for _, pm := range plist {
					pmMap, _ := pm.(map[string]any)
					r.Ports = append(r.Ports, parsePort(pmMap))
				}
			}
		}
		out = append(out, r)
	}
	return out, present
}

func parsePeer(m map[string]any) netpolPeer {
	p := netpolPeer{Raw: fmt.Sprintf("%v", m)}
	if m == nil {
		m = map[string]any{}
	}
	if ps, ok := m["podSelector"]; ok && ps != nil {
		p.HasPodSelector = true
		sel, err := selectorFromMap(asAnyMap(ps))
		if err != nil {
			p.SelectorErr = err
		} else {
			p.PodSelector = sel
		}
	}
	if ns, ok := m["namespaceSelector"]; ok && ns != nil {
		p.HasNamespaceSelector = true
		sel, err := selectorFromMap(asAnyMap(ns))
		if err != nil {
			p.SelectorErr = err
		} else {
			p.NamespaceSelector = sel
		}
	}
	if ib, ok := m["ipBlock"]; ok && ib != nil {
		ibMap, _ := ib.(map[string]any)
		p.IPBlock = parseIPBlock(ibMap)
	}
	return p
}

func asAnyMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func parseIPBlock(m map[string]any) *ipBlock {
	b := &ipBlock{CIDR: stringValue(m["cidr"]), Raw: fmt.Sprintf("%v", m)}
	if ex, ok := m["except"].([]any); ok {
		for _, e := range ex {
			if s, ok := e.(string); ok {
				b.Except = append(b.Except, s)
			}
		}
	}
	if b.CIDR == "" {
		b.Invalid = "missing cidr"
		return b
	}
	if _, _, err := net.ParseCIDR(b.CIDR); err != nil {
		b.Invalid = "invalid cidr " + b.CIDR
		return b
	}
	for _, e := range b.Except {
		if _, _, err := net.ParseCIDR(e); err != nil {
			b.Invalid = "invalid except " + e
			return b
		}
	}
	return b
}

func parsePort(m map[string]any) netpolPort {
	p := netpolPort{Protocol: strings.ToUpper(stringValue(m["protocol"]))}
	if p.Protocol == "" {
		p.Protocol = "TCP"
	}
	switch v := m["port"].(type) {
	case nil:
		p.Port = ""
	case string:
		p.Port = strings.TrimSpace(v)
	case float64:
		p.Port = fmt.Sprintf("%d", int(v))
	case int:
		p.Port = fmt.Sprintf("%d", v)
	case int64:
		p.Port = fmt.Sprintf("%d", v)
	default:
		p.Port = strings.TrimSpace(fmt.Sprintf("%v", v))
	}
	if ev, ok := m["endPort"]; ok && ev != nil {
		switch n := ev.(type) {
		case float64:
			p.EndPort = int(n)
		case int:
			p.EndPort = n
		case int64:
			p.EndPort = int(n)
		}
	}
	if p.Protocol != "TCP" && p.Protocol != "UDP" && p.Protocol != "SCTP" {
		p.Invalid = "unsupported protocol " + p.Protocol
	}
	switch {
	case p.EndPort != 0 && p.Port == "":
		p.Invalid = "endPort set without port"
	case p.EndPort != 0 && !isNumericPort(p.Port):
		p.Invalid = "endPort set with non-numeric port " + p.Port
	case p.EndPort > 65535:
		p.Invalid = fmt.Sprintf("endPort %d out of range", p.EndPort)
	case p.EndPort != 0 && p.EndPort < portNumber(p.Port):
		p.Invalid = fmt.Sprintf("endPort %d lower than port %s", p.EndPort, p.Port)
	case p.Port != "" && !validPortSpec(p.Port):
		p.Invalid = "invalid port " + p.Port
	}
	p.Raw = p.Invalid
	return p
}

func portNumber(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int(r-'0')
	}
	return n
}

// validPortSpec validates a single NetworkPolicy port value: either an integer
// in 1..65535, or a Kubernetes IANA service name (<=15 chars, lowercase
// alphanumeric/dash, containing at least one letter). A dash-formatted range such
// as "8000-8010" is invalid; ranges are expressed with port + endPort.
func validPortSpec(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	if isNumericPort(s) {
		return true
	}
	// A purely numeric token that failed range validation is invalid, not a named port.
	allDigits := true
	for _, r := range s {
		if r < '0' || r > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return false
	}
	// named port (IANA_SVC_NAME)
	if len(s) > 15 {
		return false
	}
	hasLetter := false
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			hasLetter = true
		case r >= '0' && r <= '9':
		case r == '-':
		default:
			return false
		}
	}
	return hasLetter
}

func isNumericPort(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	if len(s) > 5 {
		return false
	}
	n := 0
	for _, r := range s {
		n = n*10 + int(r-'0')
	}
	return n >= 1 && n <= 65535
}

func policyRuleProblems(np netpol) []string {
	var out []string
	for _, dir := range []string{directionIngress, directionEgress} {
		for i, r := range np.Rules[dir] {
			for _, p := range r.Ports {
				if p.Raw != "" {
					out = append(out, fmt.Sprintf("%s rule[%d] %s", dir, i, p.Raw))
				}
			}
			for _, peer := range r.Peers {
				if peer.IPBlock != nil && peer.IPBlock.Invalid != "" {
					out = append(out, fmt.Sprintf("%s rule[%d] ipBlock %s", dir, i, peer.IPBlock.Invalid))
				}
				if peer.SelectorErr != nil {
					out = append(out, fmt.Sprintf("%s rule[%d] selector %s", dir, i, peer.SelectorErr.Error()))
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// policyUnresolvableNamespacePeers lists peers whose namespaceSelector cannot be
// resolved from the rendered Namespace objects.
func policyUnresolvableNamespacePeers(np netpol, renderedNamespaces []manifest.Resource) []string {
	var out []string
	seen := map[string]bool{}
	for _, dir := range []string{directionIngress, directionEgress} {
		for i, r := range np.Rules[dir] {
			for j, peer := range r.Peers {
				if !peer.HasNamespaceSelector || peer.SelectorErr != nil {
					continue
				}
				// An empty namespaceSelector matches every namespace, so it is
				// deterministically resolved without any Namespace objects.
				if peer.NamespaceSelector != nil && peer.NamespaceSelector.Empty() {
					continue
				}
				// Try to resolve against rendered namespaces.
				matchedAny := false
				for _, ns := range renderedNamespaces {
					if peer.NamespaceSelector.Matches(labels.Set(ns.Labels)) {
						matchedAny = true
						break
					}
				}
				if matchedAny && len(renderedNamespaces) > 0 {
					continue
				}
				key := fmt.Sprintf("%s rule[%d] peer[%d] namespaceSelector=%s", dir, i, j, selectorString(peer.NamespaceSelector))
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, key)
			}
		}
	}
	sort.Strings(out)
	return out
}

func applicablePolicies(p podTarget, policies []netpol, defaultNS string) []netpol {
	var out []netpol
	for _, np := range policies {
		ns := namespaceFor(np.Resource, defaultNS)
		if ns != p.Namespace {
			continue
		}
		if np.SelectorErr != nil {
			continue
		}
		if !np.Selector.Matches(labels.Set(p.Labels)) {
			continue
		}
		out = append(out, np)
	}
	return out
}

func coverageNames(applicable []netpol, dir string) []string {
	var out []string
	for _, np := range applicable {
		if np.hasDirection(dir) {
			out = append(out, manifestRef(np.Resource))
		}
	}
	if len(out) == 0 {
		for _, np := range applicable {
			out = append(out, manifestRef(np.Resource))
		}
	}
	sort.Strings(out)
	return out
}

type dirCoverage struct {
	// Selected: at least one applicable policy selects this pod.
	Selected bool
	// Declared: at least one applicable policy lists this direction in policyTypes.
	Declared bool
	// Isolated: declared and no allow-all rule exists in that direction.
	Isolated bool
	// AllowAll: at least one applicable policy has an allow-all rule for the direction.
	AllowAll      bool
	AllowAllRules []string
}

// directionCoverage unions applicable policies per direction.
func directionCoverage(applicable []netpol) map[string]dirCoverage {
	out := map[string]dirCoverage{}
	for _, dir := range []string{directionIngress, directionEgress} {
		c := dirCoverage{}
		for _, np := range applicable {
			c.Selected = true
			if !np.hasDirection(dir) {
				continue
			}
			c.Declared = true
			allowAllNames := np.allowAllRuleNames(dir)
			if len(allowAllNames) > 0 {
				c.AllowAll = true
				c.AllowAllRules = append(c.AllowAllRules, allowAllNames...)
			}
		}
		c.Isolated = c.Declared && !c.AllowAll
		sort.Strings(c.AllowAllRules)
		out[dir] = c
	}
	return out
}

func selectorFromMap(m map[string]any) (labels.Selector, error) {
	if m == nil {
		return labels.Everything(), nil
	}
	sel := &metav1.LabelSelector{}
	if ml, ok := m["matchLabels"].(map[string]any); ok {
		sel.MatchLabels = map[string]string{}
		for k, v := range ml {
			if s, ok := v.(string); ok {
				sel.MatchLabels[k] = s
			}
		}
	} else if len(m) > 0 && m["matchExpressions"] == nil {
		sel.MatchLabels = map[string]string{}
		for k, v := range m {
			if s, ok := v.(string); ok {
				sel.MatchLabels[k] = s
			}
		}
	}
	if me, ok := m["matchExpressions"].([]any); ok {
		for _, e := range me {
			em, ok := e.(map[string]any)
			if !ok {
				continue
			}
			req := metav1.LabelSelectorRequirement{Key: stringValue(em["key"]), Operator: metav1.LabelSelectorOperator(stringValue(em["operator"]))}
			if vals, ok := em["values"].([]any); ok {
				for _, v := range vals {
					if s, ok := v.(string); ok {
						req.Values = append(req.Values, s)
					}
				}
			}
			sel.MatchExpressions = append(sel.MatchExpressions, req)
		}
	}
	return metav1.LabelSelectorAsSelector(sel)
}

func selectorString(sel labels.Selector) string {
	if sel == nil {
		return "{}"
	}
	if sel.Empty() {
		return "{}"
	}
	return sel.String()
}

func manifestRefFromFinding(r findings.ResourceRef) string {
	ns := r.Namespace
	if ns == "" {
		ns = "_cluster"
	}
	return r.APIVersion + "/" + r.Kind + " " + ns + "/" + r.Name
}
