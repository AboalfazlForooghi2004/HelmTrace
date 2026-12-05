package analyzer

import (
	"fmt"
	"sort"
	"strings"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

// CorrelateLiveEvidence enriches findings that were produced from a rendered or
// release-manifest inventory with live Kubernetes observations that were already
// collected for the same scan. It never performs additional API calls and never
// replaces manifest evidence: live observations are appended in a clearly
// labeled section, and the finding's verification method stays attributed to
// the source that produced it.
//
// Two corrections are applied:
//   - KS-C-0034 (automatic ServiceAccount token mapping) is re-evaluated against
//     the collected live Pod and ServiceAccount objects so the effective
//     automount setting is reported as Confirmed when it was actually observed,
//     instead of remaining an Inferred manifest-only assumption.
//   - Static and live HT-NETPOL-001 findings that describe the same missing
//     policy coverage for the same workload are correlated into a single
//     finding that preserves both evidence sources.
func CorrelateLiveEvidence(in []findings.Finding, liveAll []manifest.Resource, defaultNS string) []findings.Finding {
	if len(in) == 0 || len(liveAll) == 0 {
		return in
	}
	out := enrichKubescapeServiceAccountEvidence(in, liveAll, defaultNS)
	return correlateNetworkPolicyCoverage(out, liveAll, defaultNS)
}

// liveServiceAccountPod is an already-collected live Pod and its pod spec.
type liveServiceAccountPod struct {
	Resource manifest.Resource
	Spec     map[string]any
}

// enrichKubescapeServiceAccountEvidence upgrades KS-C-0034 findings with the
// live Pod/ServiceAccount configuration that was already collected. The static
// evidence remains intact; the live observation is appended separately.
func enrichKubescapeServiceAccountEvidence(in []findings.Finding, liveAll []manifest.Resource, defaultNS string) []findings.Finding {
	index := buildLiveOwnerIndex(liveAll)
	pods := collectLiveServiceAccountPods(liveAll)
	if len(pods) == 0 {
		return in
	}
	serviceAccounts := map[string]manifest.Resource{}
	for _, r := range liveAll {
		if strings.EqualFold(r.Kind, "ServiceAccount") {
			serviceAccounts[namespaceFor(r, "")+"/"+r.Name] = r
		}
	}

	out := append([]findings.Finding(nil), in...)
	changed := false
	for i := range out {
		f := &out[i]
		if f.RuleID != "KS-C-0034" || f.VerificationMethod != findings.VerificationStatic {
			continue
		}
		matches := livePodsForWorkload(*f, pods, index, defaultNS)
		if len(matches) == 0 {
			continue
		}

		var observations []string
		allConfirmed := true
		for _, pod := range matches {
			observation, confirmed, effective := liveServiceAccountObservation(pod, serviceAccounts)
			observations = append(observations, observation)
			if !confirmed || !effective {
				allConfirmed = false
			}
		}
		if len(observations) == 0 {
			continue
		}
		f.Evidence += " | liveEvidence[kind=kubernetes-api]: " + strings.Join(observations, "; ")
		f.EvidenceSource.Detail = appendDetail(f.EvidenceSource.Detail, "live=kubernetes-api pods="+livePodRefs(matches))
		if allConfirmed {
			f.VerificationStatus = findings.StatusConfirmed
			if f.Confidence == findings.ConfidenceMedium || f.Confidence == findings.ConfidenceLow {
				f.Confidence = findings.ConfidenceHigh
			}
		} else if f.VerificationStatus == findings.StatusConfirmed {
			// Live state did not confirm the manifest-level condition; keep the
			// observation but do not claim stronger verification than was seen.
			f.VerificationStatus = findings.StatusInferred
		}
		changed = true
	}
	if !changed {
		return in
	}
	return out
}

func collectLiveServiceAccountPods(resources []manifest.Resource) []liveServiceAccountPod {
	var out []liveServiceAccountPod
	for _, r := range resources {
		if !strings.EqualFold(r.Kind, "Pod") {
			continue
		}
		spec := podSpecFromResource(r)
		if spec == nil {
			continue
		}
		out = append(out, liveServiceAccountPod{Resource: r, Spec: spec})
	}
	sort.Slice(out, func(i, j int) bool {
		return namespaceFor(out[i].Resource, "")+"/"+out[i].Resource.Name < namespaceFor(out[j].Resource, "")+"/"+out[j].Resource.Name
	})
	return out
}

// livePodsForWorkload maps live Pods to the static workload that owns them. A
// Pod matches only when its resolved top-level owner has the same kind, name
// and namespace as the static finding's resource. Standalone Pods match a
// static Pod of the same name.
func livePodsForWorkload(f findings.Finding, pods []liveServiceAccountPod, index liveOwnerIndex, defaultNS string) []liveServiceAccountPod {
	findingNS := f.Resource.Namespace
	if findingNS == "" {
		findingNS = defaultNS
	}
	var out []liveServiceAccountPod
	for _, pod := range pods {
		ns := namespaceFor(pod.Resource, "")
		if findingNS != "" && ns != findingNS {
			continue
		}
		if strings.EqualFold(f.Resource.Kind, "Pod") {
			if pod.Resource.Name == f.Resource.Name {
				out = append(out, pod)
			}
			continue
		}
		root, _, err := index.resolveRoot(ns, resourceOwnerRefs(pod.Resource))
		if err != nil {
			continue
		}
		if strings.EqualFold(root.Kind, f.Resource.Kind) && root.Name == f.Resource.Name {
			out = append(out, pod)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return namespaceFor(out[i].Resource, "")+"/"+out[i].Resource.Name < namespaceFor(out[j].Resource, "")+"/"+out[j].Resource.Name
	})
	return out
}

// liveServiceAccountObservation reports the ServiceAccount token configuration
// of an already-collected Pod. Token contents are never read: only safe metadata such
// as volume names, mount paths, audiences and expiration is included.
//
// confirmed is true only when the effective automount setting was actually
// observed (an explicit Pod value, or a collected ServiceAccount object whose
// field is set or defaulted). A missing ServiceAccount keeps the finding
// Inferred, matching the static analyzer's conservative behavior.
func liveServiceAccountObservation(pod liveServiceAccountPod, serviceAccounts map[string]manifest.Resource) (evidence string, confirmed bool, effective bool) {
	ns := namespaceFor(pod.Resource, "")
	saName := stringValue(pod.Spec["serviceAccountName"])
	if saName == "" {
		saName = stringValue(pod.Spec["serviceAccount"])
	}
	if saName == "" {
		saName = "default"
	}
	podAutomount, podSet := boolValue(pod.Spec["automountServiceAccountToken"])

	sa, saFound := serviceAccounts[ns+"/"+saName]
	saSet := false
	saValue := false
	if saFound {
		if v, ok := boolValue(sa.Raw["automountServiceAccountToken"]); ok {
			saSet = true
			saValue = v
		}
	}

	effective = true
	confirmed = true
	switch {
	case podSet:
		effective = podAutomount
	case saFound && saSet:
		effective = saValue
	case saFound:
		// A collected ServiceAccount with the field unset uses the Kubernetes
		// default (true), so the effective value is observed.
		effective = true
	default:
		effective = true
		confirmed = false
	}

	podValue := "<unset>"
	if podSet {
		podValue = fmt.Sprintf("%t", podAutomount)
	}
	saState := "not collected"
	if saFound {
		if saSet {
			saState = fmt.Sprintf("present automount=%t", saValue)
		} else {
			saState = "present automount=<unset> (Kubernetes default true)"
		}
	}

	explicitVolumes, automaticVolumes := liveProjectedTokenVolumes(pod.Spec, extractContainers(pod.Spec))
	evidence = fmt.Sprintf("pod=%s/%s serviceAccount=%s pod.automountServiceAccountToken=%s serviceAccountObject=%s effectiveAutomount=%t",
		ns, pod.Resource.Name, saName, podValue, saState, effective)
	if len(explicitVolumes) > 0 {
		evidence += " explicitProjectedTokenVolume=true (" + strings.Join(explicitVolumes, "; ") + ")"
	} else {
		evidence += " explicitProjectedTokenVolume=false"
	}
	if len(automaticVolumes) > 0 {
		evidence += " automaticProjectedVolume=true (" + strings.Join(automaticVolumes, "; ") + ")"
	}
	evidence += " projected token volumes are deliberate mounts and are not automatic mapping"
	if !confirmed {
		evidence += "; live ServiceAccount object was not collected, so the effective value remains inferred"
	} else if !effective {
		evidence += "; live configuration does not confirm automatic mapping"
	}
	return evidence, confirmed, effective
}

// liveProjectedTokenVolumes splits projected ServiceAccount token volumes into
// template-declared volumes and the kube-api-access-* volume that Kubernetes
// injects automatically. The automatic volume must never be presented as an
// explicitly declared Helm template volume.
func liveProjectedTokenVolumes(podSpec map[string]any, containers []containerSpec) (explicit, automatic []string) {
	volumes, _ := podSpec["volumes"].([]any)
	type tokenVolume struct {
		name, audience, path string
		expiration           int
		automatic            bool
	}
	tokens := map[string]tokenVolume{}
	for _, raw := range volumes {
		volume, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		projected, ok := volume["projected"].(map[string]any)
		if !ok {
			continue
		}
		sources, _ := projected["sources"].([]any)
		for _, rawSource := range sources {
			source, ok := rawSource.(map[string]any)
			if !ok {
				continue
			}
			token, ok := source["serviceAccountToken"].(map[string]any)
			if !ok {
				continue
			}
			name := stringValue(volume["name"])
			tokens[name] = tokenVolume{
				name:       name,
				audience:   stringValue(token["audience"]),
				path:       stringValue(token["path"]),
				expiration: intValue(token["expirationSeconds"]),
				automatic:  strings.HasPrefix(name, "kube-api-access-"),
			}
			break
		}
	}
	if len(tokens) == 0 {
		return nil, nil
	}
	mounts := map[string][]string{}
	for _, c := range containers {
		rawMounts, _ := c.Raw["volumeMounts"].([]any)
		for _, rawMount := range rawMounts {
			mount, ok := rawMount.(map[string]any)
			if !ok {
				continue
			}
			name := stringValue(mount["name"])
			if _, ok := tokens[name]; !ok {
				continue
			}
			mounts[name] = append(mounts[name], fmt.Sprintf("container=%s mountPath=%s readOnly=%t", c.Name, stringValue(mount["mountPath"]), boolTrue(mount["readOnly"])))
		}
	}
	for _, tv := range tokens {
		entry := fmt.Sprintf("volume=%s audience=%s expirationSeconds=%d tokenPath=%s", tv.name, valueOrUnknown(tv.audience), tv.expiration, valueOrUnknown(tv.path))
		if len(mounts[tv.name]) > 0 {
			entry += " " + strings.Join(mounts[tv.name], " ")
		}
		if tv.automatic {
			automatic = append(automatic, entry)
		} else {
			explicit = append(explicit, entry)
		}
	}
	sort.Strings(explicit)
	sort.Strings(automatic)
	return explicit, automatic
}

// correlateNetworkPolicyCoverage merges a static HT-NETPOL-001 finding with the
// live HT-NETPOL-001 finding for the same workload. Matching uses resolved Pod
// ownership, not title or rule similarity, so genuinely different states stay
// separate:
//   - a rendered policy that exists while no live policy does leaves only the
//     live finding,
//   - a live externally managed policy while the chart has none leaves only the
//     static finding,
//   - a live-only Pod has no static workload to merge into,
//   - two different workloads keep independent findings.
func correlateNetworkPolicyCoverage(in []findings.Finding, liveAll []manifest.Resource, defaultNS string) []findings.Finding {
	index := buildLiveOwnerIndex(liveAll)
	staticByWorkload := map[string]int{}
	for i, f := range in {
		if f.RuleID == "HT-NETPOL-001" && f.VerificationMethod == findings.VerificationStatic {
			ref := f.Resource
			if ref.Namespace == "" {
				ref.Namespace = defaultNS
			}
			staticByWorkload[workloadIdentity(ref)] = i
		}
	}
	if len(staticByWorkload) == 0 {
		return in
	}

	out := append([]findings.Finding(nil), in...)
	dropped := map[int]bool{}
	for i, f := range in {
		if f.RuleID != "HT-NETPOL-001" || f.VerificationMethod != findings.VerificationKubernetesAPI {
			continue
		}
		if !strings.EqualFold(f.Resource.Kind, "Pod") {
			continue
		}
		key := workloadIdentity(f.Resource)
		if pod, ok := findLivePodResource(liveAll, f.Resource); ok {
			if root, _, err := index.resolveRoot(namespaceFor(pod, ""), resourceOwnerRefs(pod)); err == nil {
				key = workloadIdentity(resourceRef(root, ""))
			}
		}
		staticIdx, ok := staticByWorkload[key]
		if !ok || dropped[staticIdx] {
			continue
		}
		out[staticIdx].Evidence += " | liveEvidence[kind=kubernetes-api status=" + string(f.VerificationStatus) + "]: " + f.Evidence
		out[staticIdx].EvidenceSource.Detail = appendDetail(out[staticIdx].EvidenceSource.Detail, "live=kubernetes-api pod="+f.Resource.Namespace+"/"+f.Resource.Name)
		dropped[i] = true
	}

	if len(dropped) == 0 {
		return in
	}
	merged := make([]findings.Finding, 0, len(out)-len(dropped))
	for i := range out {
		if dropped[i] {
			continue
		}
		merged = append(merged, out[i])
	}
	return merged
}

func workloadIdentity(r findings.ResourceRef) string {
	ns := r.Namespace
	if ns == "" {
		ns = "_cluster"
	}
	return strings.ToLower(r.Kind) + "|" + ns + "|" + r.Name
}

func findLivePodResource(resources []manifest.Resource, ref findings.ResourceRef) (manifest.Resource, bool) {
	for _, r := range resources {
		if !strings.EqualFold(r.Kind, "Pod") {
			continue
		}
		if namespaceFor(r, "") == ref.Namespace && r.Name == ref.Name {
			return r, true
		}
	}
	return manifest.Resource{}, false
}

func livePodRefs(pods []liveServiceAccountPod) string {
	refs := make([]string, 0, len(pods))
	for _, p := range pods {
		refs = append(refs, namespaceFor(p.Resource, "")+"/"+p.Resource.Name)
	}
	sort.Strings(refs)
	return strings.Join(refs, ",")
}

func appendDetail(existing, addition string) string {
	if strings.TrimSpace(addition) == "" {
		return existing
	}
	if strings.Contains(existing, addition) {
		return existing
	}
	if existing == "" {
		return addition
	}
	return existing + "; " + addition
}
