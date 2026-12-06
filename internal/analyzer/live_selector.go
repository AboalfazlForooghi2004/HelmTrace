package analyzer

import (
	"context"
	"errors"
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
	allLiveServices, _ := collectSelectorResources(allLive)
	livePods := collectLivePods(allLive)
	endpointSlices := collectEndpointSlices(allLive)
	// Owner references are resolved only against objects already collected in
	// this namespace; no additional API call is made.
	ownerIndex := buildLiveOwnerIndex(allLive)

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

	var out []findings.Finding
	for _, liveSvc := range liveServices {
		sel := serviceSelectorSpec(liveSvc)
		ns := namespaceFor(liveSvc, input.Namespace)
		if len(sel) == 0 {
			// Selectorless/ExternalName services: do not emit selector-mismatch findings based on label selection.
			// If manually managed EndpointSlices exist, they are not selector-based backends.
			continue
		}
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

		// HT-LIVE-SVC-002 compares selected Pods with rendered workload intent.
		// A Service selector selects Pods only, so the comparison resolves each
		// selected Pod to the workload that owns it and never counts a Pod's own
		// ReplicaSet or Deployment as an additional backend.
		if hasRendered && selectorSpecsEqual(serviceSelectorSpec(renderedSvc), sel) {
			liveIdentities, ownerChains, unresolvedOwners := selectedBackendIdentities(matchedPods, ownerIndex)
			var unexpected, missing []string
			for _, id := range liveIdentities {
				if !containsString(expectedWorkloads, id) {
					unexpected = append(unexpected, id)
				}
			}
			for _, ew := range expectedWorkloads {
				if !containsString(liveIdentities, ew) {
					missing = append(missing, ew)
				}
			}
			if len(unexpected) > 0 || (len(missing) > 0 && len(liveIdentities) > 0) {
				var chains []string
				for _, id := range unexpected {
					if c := ownerChains[id]; c != "" {
						chains = append(chains, c)
					}
				}
				sort.Strings(chains)
				out = append(out, liveFinding("HT-LIVE-SVC-002", "Live Pod/workload matches differ from rendered expectations", findings.SeverityMedium, liveSvc, findings.StatusInferred,
					fmt.Sprintf("service=%s namespace=%s renderedSelector=%s liveSelector=%s expectedRenderedWorkloads=%s selectedPodOwners=%s unexpectedPodOwners=%s missingExpectedOwners=%s matchedPods=%s ownerChains=%s unresolvedPodOwners=%s",
						manifestRef(liveSvc), ns, formatSelectorSpec(serviceSelectorSpec(renderedSvc)), formatSelectorSpec(sel), strings.Join(expectedWorkloads, ","), strings.Join(liveIdentities, ","), strings.Join(unexpected, ","), strings.Join(missing, ","), strings.Join(podNames(matchedPods), ","), strings.Join(chains, "; "), strings.Join(unresolvedOwners, "; ")),
					"Review selector intent and the owning workloads of the selected Pods. Ownership is resolved through ownerReferences; ownership that could not be resolved is reported separately and is not counted as an unexpected backend."))
			}
		}

		// Release isolation: Service in release A should not silently select Pods owned by release B.
		if strings.TrimSpace(input.ReleaseName) != "" {
			unexpectedPods, unknownOwnershipPods := classifyPodsForRelease(matchedReadyPods, ownerIndex, input.ReleaseName)
			if len(unexpectedPods) > 0 {
				out = append(out, liveFinding("HT-LIVE-SVC-006", "Service selector matches Pods outside requested release ownership", findings.SeverityHigh, liveSvc, findings.StatusInferred,
					fmt.Sprintf("service=%s namespace=%s release=%s selector=%s otherReleasePods=%s ownershipEvidence=owner-chain-strong-conflict ownerChains=%s",
						manifestRef(liveSvc), ns, input.ReleaseName, formatSelectorSpec(sel), strings.Join(podOwnershipRefs(unexpectedPods), ","), strings.Join(podOwnershipChains(unexpectedPods), "; ")),
					"Ensure Service selectors are release-scoped. A Service matching Pods owned by another release may indicate unintended backend selection; confirm the owning workload's Helm release metadata and selector labels."))
			}
			if len(unknownOwnershipPods) > 0 {
				out = append(out, liveFinding("HT-LIVE-SVC-007", "Service selector matches Pods with unknown release ownership", findings.SeverityLow, liveSvc, findings.StatusInferred,
					fmt.Sprintf("service=%s namespace=%s release=%s selector=%s unknownOwnershipPods=%s ownershipEvidence=%s ownershipDetail=%s",
						manifestRef(liveSvc), ns, input.ReleaseName, formatSelectorSpec(sel), strings.Join(podOwnershipRefs(unknownOwnershipPods), ","), ownershipEvidenceSummary(unknownOwnershipPods), strings.Join(podOwnershipReasons(unknownOwnershipPods), "; ")),
					"Confirm whether these Pods belong to the requested release. HelmTrace resolves ownership through ownerReferences and Helm release metadata on the owning workload; it does not claim another release when ownership cannot be established."))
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
		backends := endpointSliceBackends(esForSvc)
		if len(backends.Unresolved) > 0 || unknownReadiness || backends.hasUnknownState() {
			out = append(out, liveFinding("HT-LIVE-SVC-004", "EndpointSlice backend comparison inconclusive", findings.SeverityLow, liveSvc, findings.StatusInferred,
				fmt.Sprintf("service=%s namespace=%s selector=%s matchedReadyPods=%s endpointSlices=%d readyBackends=%s notReadyBackends=%s unknownReadinessBackends=%s terminatingBackends=%s unresolvedTargetRefs=%s podUnknownReadiness=%t",
					manifestRef(liveSvc), ns, formatSelectorSpec(sel), strings.Join(podNames(matchedReadyPods), ","), len(esForSvc), strings.Join(setKeys(backends.Ready), ","), strings.Join(setKeys(backends.NotReady), ","), strings.Join(setKeys(backends.Unknown), ","), strings.Join(setKeys(backends.Terminating), ","), strings.Join(backends.Unresolved, ","), unknownReadiness),
				"EndpointSlice readiness, serving, or terminating state could not be fully resolved; an endpoint with no ready condition is unknown, not confirmed ready. HelmTrace did not confirm a backend mismatch."))
			continue
		}
		podSet := map[string]bool{}
		for _, p := range matchedReadyPods {
			podSet[p.Namespace+"/"+p.Name] = true
		}
		var missingInES, extraInES []string
		for p := range podSet {
			if !backends.Ready[p] {
				missingInES = append(missingInES, p)
			}
		}
		for b := range backends.Ready {
			if !podSet[b] {
				extraInES = append(extraInES, b)
			}
		}
		sort.Strings(missingInES)
		sort.Strings(extraInES)
		if len(missingInES) > 0 || len(extraInES) > 0 {
			out = append(out, liveFinding("HT-LIVE-SVC-004", "EndpointSlice backends differ from selector-matched ready live Pods", findings.SeverityMedium, liveSvc, findings.StatusConfirmed,
				fmt.Sprintf("service=%s namespace=%s selector=%s matchedReadyPods=%s readyEndpointSliceBackends=%s notReadyBackends=%s missingInEndpointSlices=%s extraInEndpointSlices=%s", manifestRef(liveSvc), ns, formatSelectorSpec(sel), strings.Join(podNames(matchedReadyPods), ","), strings.Join(setKeys(backends.Ready), ","), strings.Join(setKeys(backends.NotReady), ","), strings.Join(missingInES, ","), strings.Join(extraInES, ",")),
				"Investigate selector, pod readiness, and EndpointSlice state. This is a live observation; it may indicate drift or transient readiness, not confirmed impersonation."))
		}
	}

	checks := []findings.CheckResult{{Name: a.Name(), Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI, Reason: fmt.Sprintf("analyzed %d live Services, %d live Pods, %d EndpointSlices (namespace-wide before release scoping); Service selectors applied to Pod labels and Pod ownership resolved through ownerReferences", len(liveServices), len(livePods), len(endpointSlices))}}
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

func kubernetesReleaseOwnershipFromLabels(labels, annotations map[string]string, namespace, releaseName string) manifest.Ownership {
	r := manifest.Resource{Namespace: namespace, Labels: labels, Annotations: annotations}
	return kubernetesReleaseOwnership(r, releaseName)
}

// --- Pod ownership resolution -------------------------------------------------

var (
	// errNoControllerOwner means the object has no ownerReferences at all.
	errNoControllerOwner = errors.New("no ownerReference")
	// errAmbiguousOwner means several ownerReferences exist and none (or more
	// than one) is marked as the controller.
	errAmbiguousOwner = errors.New("ambiguous ownerReferences: no single controller owner")
	// errOwnerNotCollected means the referenced owner was not part of the
	// collected namespace inventory.
	errOwnerNotCollected = errors.New("owning object was not collected")
	// errOwnerUIDMismatch means the ownerReference UID does not match the
	// collected object, which happens when a name was reused after recreation.
	errOwnerUIDMismatch = errors.New("ownerReference uid does not match the collected object")
	// errOwnerChainTooDeep bounds owner traversal.
	errOwnerChainTooDeep = errors.New("owner chain exceeds the supported depth")
)

// maxOwnerChainDepth bounds ownership resolution. Pod -> ReplicaSet ->
// Deployment is depth 2; the extra hops cover Job -> CronJob.
const maxOwnerChainDepth = 4

// liveOwnerRef is one ownerReference hop as collected from metadata.
type liveOwnerRef struct {
	APIVersion string
	Kind       string
	Name       string
	UID        string
	Controller bool
}

// liveOwnerIndex resolves ownerReferences against already-collected resources in
// the same namespace. It never performs an API call.
type liveOwnerIndex struct {
	byUID     map[string]manifest.Resource
	byRef     map[string]manifest.Resource
	ambiguous map[string]bool
}

func buildLiveOwnerIndex(resources []manifest.Resource) liveOwnerIndex {
	idx := liveOwnerIndex{
		byUID:     map[string]manifest.Resource{},
		byRef:     map[string]manifest.Resource{},
		ambiguous: map[string]bool{},
	}
	for _, r := range resources {
		if uid := resourceUID(r); uid != "" {
			if _, exists := idx.byUID[uid]; !exists {
				idx.byUID[uid] = r
			}
		}
		key := ownerLookupKey(r.Namespace, r.Kind, r.Name)
		if _, exists := idx.byRef[key]; exists {
			idx.ambiguous[key] = true
			continue
		}
		idx.byRef[key] = r
	}
	return idx
}

func ownerLookupKey(ns, kind, name string) string {
	if ns == "" {
		ns = "default"
	}
	return ns + "/" + strings.ToLower(kind) + "/" + name
}

func resourceUID(r manifest.Resource) string {
	meta := resourceMetadata(r.Raw)
	return stringValue(meta["uid"])
}

func resourceMetadata(raw map[string]any) map[string]any {
	meta, _ := raw["metadata"].(map[string]any)
	return meta
}

// resourceOwnerRefs reads ownerReferences from an already-collected resource.
func resourceOwnerRefs(r manifest.Resource) []liveOwnerRef {
	raw, _ := resourceMetadata(r.Raw)["ownerReferences"].([]any)
	if len(raw) == 0 {
		return nil
	}
	out := make([]liveOwnerRef, 0, len(raw))
	for _, item := range raw {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		controller, _ := m["controller"].(bool)
		out = append(out, liveOwnerRef{
			APIVersion: stringValue(m["apiVersion"]),
			Kind:       stringValue(m["kind"]),
			Name:       stringValue(m["name"]),
			UID:        stringValue(m["uid"]),
			Controller: controller,
		})
	}
	return out
}

// controllerOwnerRef prefers the single controller ownerReference. A single
// ownerReference is accepted even without the controller flag because it is
// unambiguous.
func controllerOwnerRef(refs []liveOwnerRef) (liveOwnerRef, bool) {
	var controllers []liveOwnerRef
	for _, r := range refs {
		if r.Controller {
			controllers = append(controllers, r)
		}
	}
	if len(controllers) == 1 {
		return controllers[0], true
	}
	if len(controllers) > 1 {
		return liveOwnerRef{}, false
	}
	if len(refs) == 1 {
		return refs[0], true
	}
	return liveOwnerRef{}, false
}

// nextOwnerRef returns the owner of a resolved object.
func nextOwnerRef(r manifest.Resource) (liveOwnerRef, bool, error) {
	refs := resourceOwnerRefs(r)
	if len(refs) == 0 {
		return liveOwnerRef{}, false, nil
	}
	ref, ok := controllerOwnerRef(refs)
	if !ok {
		return liveOwnerRef{}, false, errAmbiguousOwner
	}
	return ref, true, nil
}

// resolve looks up one ownerReference, verifying the UID when both sides have it.
func (idx liveOwnerIndex) resolve(ns string, ref liveOwnerRef) (manifest.Resource, error) {
	if ref.Kind == "" || ref.Name == "" {
		return manifest.Resource{}, errOwnerNotCollected
	}
	if ref.UID != "" {
		if r, ok := idx.byUID[ref.UID]; ok {
			if ns != "" && r.Namespace != "" && r.Namespace != ns {
				return manifest.Resource{}, errOwnerUIDMismatch
			}
			return r, nil
		}
	}
	key := ownerLookupKey(ns, ref.Kind, ref.Name)
	if idx.ambiguous[key] {
		return manifest.Resource{}, errAmbiguousOwner
	}
	r, ok := idx.byRef[key]
	if !ok {
		return manifest.Resource{}, errOwnerNotCollected
	}
	if ref.UID != "" {
		if got := resourceUID(r); got != "" && got != ref.UID {
			return manifest.Resource{}, errOwnerUIDMismatch
		}
	}
	return r, nil
}

// resolveRoot walks ownerReferences up to the top-level controller workload.
// The returned chain lists every resolved hop, starting with the direct owner.
func (idx liveOwnerIndex) resolveRoot(ns string, refs []liveOwnerRef) (manifest.Resource, []string, error) {
	if len(refs) == 0 {
		return manifest.Resource{}, nil, errNoControllerOwner
	}
	current, ok := controllerOwnerRef(refs)
	if !ok {
		return manifest.Resource{}, nil, errAmbiguousOwner
	}
	var chain []string
	for depth := 0; depth < maxOwnerChainDepth; depth++ {
		owner, err := idx.resolve(ns, current)
		if err != nil {
			return manifest.Resource{}, chain, err
		}
		chain = append(chain, manifestRef(owner))
		next, hasNext, err := nextOwnerRef(owner)
		if err != nil {
			return manifest.Resource{}, chain, err
		}
		if !hasNext {
			return owner, chain, nil
		}
		current = next
	}
	return manifest.Resource{}, chain, errOwnerChainTooDeep
}

// selectedBackendIdentities maps selector-matched Pods to the workload that owns
// them. A Service selects Pods, so controller-created ReplicaSets and Deployments
// are never counted as additional backends: each Pod contributes exactly one
// identity (its top-level owning workload, or its own reference when standalone).
// Pods whose ownership cannot be resolved are reported separately and excluded
// from the comparison instead of being guessed at.
func selectedBackendIdentities(pods []livePod, index liveOwnerIndex) (identities []string, chains map[string]string, unresolved []string) {
	seen := map[string]bool{}
	chains = map[string]string{}
	for _, p := range pods {
		root, chain, err := index.resolveRoot(p.Namespace, p.OwnerRefs)
		var id string
		if err != nil {
			if len(p.OwnerRefs) == 0 {
				// Standalone Pod: its own reference is its identity.
				id = livePodRef(p)
			} else {
				unresolved = append(unresolved, livePodRef(p)+": "+err.Error())
				continue
			}
		} else {
			id = manifestRef(root)
			chains[id] = strings.Join(append([]string{livePodRef(p)}, chain...), " -> ")
		}
		if !seen[id] {
			seen[id] = true
			identities = append(identities, id)
		}
	}
	sort.Strings(identities)
	sort.Strings(unresolved)
	return identities, chains, unresolved
}

func livePodRef(p livePod) string {
	ns := p.Namespace
	if ns == "" {
		ns = "_cluster"
	}
	return fmt.Sprintf("v1 Pod %s/%s", ns, p.Name)
}

// podOwnershipOutcome is the resolved release ownership of one selected Pod.
type podOwnershipOutcome struct {
	Pod        livePod
	RootRef    string
	Chain      string
	Standalone bool
	Resolved   bool
	Conflict   bool
	Confidence manifest.OwnershipConfidence
	Reason     string
}

// resolvePodOwnership decides release ownership of a Pod from its own metadata
// plus, when its owner chain resolves, the owning workload's Helm metadata.
// Labels alone never imply ownership.
func resolvePodOwnership(pod livePod, releaseName string, index liveOwnerIndex) podOwnershipOutcome {
	out := podOwnershipOutcome{Pod: pod, Confidence: manifest.OwnershipUnknown}
	direct := kubernetesReleaseOwnershipFromLabels(pod.Labels, pod.Annotations, pod.Namespace, releaseName)
	root, chain, err := index.resolveRoot(pod.Namespace, pod.OwnerRefs)
	if err != nil {
		if errors.Is(err, errNoControllerOwner) {
			out.Standalone = true
			out.Resolved = true
			out.Confidence = direct.Confidence
			out.Reason = "standalone Pod has no controller ownerReference"
			if direct.Confidence == manifest.OwnershipStrong {
				out.Reason = "standalone Pod carries matching Helm release metadata"
			} else if direct.Confidence == manifest.OwnershipNone {
				out.Reason = "standalone Pod carries Helm release metadata for another release"
			}
			return out
		}
		out.Chain = strings.Join(chain, " -> ")
		out.Reason = "owner chain unresolved: " + err.Error()
		return out
	}
	ownerOwn := kubernetesReleaseOwnership(root, releaseName)
	out.Resolved = true
	out.RootRef = manifestRef(root)
	out.Chain = strings.Join(append([]string{livePodRef(pod)}, chain...), " -> ")
	if (direct.Confidence == manifest.OwnershipStrong && ownerOwn.Confidence == manifest.OwnershipNone) ||
		(direct.Confidence == manifest.OwnershipNone && ownerOwn.Confidence == manifest.OwnershipStrong) {
		out.Conflict = true
		out.Confidence = manifest.OwnershipUnknown
		out.Reason = "direct Pod Helm metadata conflicts with the owning workload's Helm metadata"
		return out
	}
	if ownerOwn.Confidence == manifest.OwnershipUnknown && direct.Confidence != manifest.OwnershipUnknown {
		out.Confidence = direct.Confidence
		out.Reason = "owning workload carries no release metadata; direct Pod metadata used"
		return out
	}
	out.Confidence = ownerOwn.Confidence
	switch ownerOwn.Confidence {
	case manifest.OwnershipStrong:
		out.Reason = "owning workload carries matching Helm release metadata"
	case manifest.OwnershipNone:
		out.Reason = "owning workload carries Helm release metadata for another release"
	default:
		out.Reason = "owning workload carries no Helm release metadata"
	}
	return out
}

// classifyPodsForRelease splits selected Pods into confirmed-other-release and
// unknown/standalone outcomes. Confirmed ownership by the requested release is
// never reported.
func classifyPodsForRelease(pods []livePod, index liveOwnerIndex, releaseName string) (other, unknown []podOwnershipOutcome) {
	for _, p := range pods {
		oc := resolvePodOwnership(p, releaseName, index)
		switch oc.Confidence {
		case manifest.OwnershipNone:
			other = append(other, oc)
		case manifest.OwnershipStrong:
			// confirmed ownership by the requested release
		default:
			unknown = append(unknown, oc)
		}
	}
	sort.Slice(other, func(i, j int) bool { return livePodRef(other[i].Pod) < livePodRef(other[j].Pod) })
	sort.Slice(unknown, func(i, j int) bool { return livePodRef(unknown[i].Pod) < livePodRef(unknown[j].Pod) })
	return other, unknown
}

func podOwnershipRefs(outcomes []podOwnershipOutcome) []string {
	out := make([]string, 0, len(outcomes))
	for _, o := range outcomes {
		out = append(out, o.Pod.Namespace+"/"+o.Pod.Name)
	}
	sort.Strings(out)
	return out
}

func podOwnershipChains(outcomes []podOwnershipOutcome) []string {
	var out []string
	for _, o := range outcomes {
		if o.Chain != "" {
			out = append(out, o.Chain)
		}
	}
	sort.Strings(out)
	return out
}

func podOwnershipReasons(outcomes []podOwnershipOutcome) []string {
	seen := map[string]bool{}
	var out []string
	for _, o := range outcomes {
		reason := o.Pod.Namespace + "/" + o.Pod.Name + "=" + o.Reason
		if o.Chain != "" {
			reason += " (" + o.Chain + ")"
		}
		if seen[reason] {
			continue
		}
		seen[reason] = true
		out = append(out, reason)
	}
	sort.Strings(out)
	return out
}

// ownershipEvidenceSummary reports the distinct ownership outcomes so standalone
// Pods, unresolved chains, and conflicting metadata are never presented as if
// they were confirmed ownership by another release.
func ownershipEvidenceSummary(outcomes []podOwnershipOutcome) string {
	kinds := map[string]bool{}
	for _, o := range outcomes {
		switch {
		case o.Conflict:
			kinds["conflicting-metadata"] = true
		case o.Standalone:
			kinds["standalone-unmanaged"] = true
		case !o.Resolved:
			kinds["owner-chain-unresolved"] = true
		default:
			kinds["no-release-metadata"] = true
		}
	}
	keys := make([]string, 0, len(kinds))
	for k := range kinds {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return "absent-or-inconclusive"
	}
	return strings.Join(keys, ",")
}

// --- Selector normalization ---------------------------------------------------

func selectorSpecsEqual(a, b map[string]any) bool {
	if !stringMapsEqual(stringMap(a["matchLabels"]), stringMap(b["matchLabels"])) {
		return false
	}
	ea, ok := normalizeSelectorExpressions(a["matchExpressions"])
	if !ok {
		return false
	}
	eb, ok := normalizeSelectorExpressions(b["matchExpressions"])
	if !ok {
		return false
	}
	if len(ea) != len(eb) {
		return false
	}
	for i := range ea {
		if ea[i] != eb[i] {
			return false
		}
	}
	return true
}

func stringMapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// normalizeSelectorExpressions renders matchExpressions as canonical, sorted
// strings so two different expression sets with the same number of entries are
// never treated as equivalent.
func normalizeSelectorExpressions(raw any) ([]string, bool) {
	if raw == nil {
		return nil, true
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, false
		}
		var values []string
		if vr, has := m["values"]; has {
			arr, ok := vr.([]any)
			if !ok {
				return nil, false
			}
			for _, v := range arr {
				s, ok := v.(string)
				if !ok {
					return nil, false
				}
				values = append(values, s)
			}
		}
		sort.Strings(values)
		out = append(out, fmt.Sprintf("%s %s [%s]", stringValue(m["key"]), stringValue(m["operator"]), strings.Join(values, ",")))
	}
	sort.Strings(out)
	return out, true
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
	UID             string
	OwnerRefs       []liveOwnerRef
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
		out = append(out, livePod{
			Namespace:   r.Namespace,
			Name:        r.Name,
			Labels:      r.Labels,
			Annotations: r.Annotations,
			Ready:       ready,
			UID:         resourceUID(r),
			OwnerRefs:   resourceOwnerRefs(r),
		})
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
	var parts []string
	if ml := stringMap(sel["matchLabels"]); len(ml) > 0 {
		parts = append(parts, formatSelector(ml))
	}
	if exprs, ok := normalizeSelectorExpressions(sel["matchExpressions"]); ok && len(exprs) > 0 {
		parts = append(parts, "exprs=["+strings.Join(exprs, " , ")+"]")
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

// endpointBackendSet is the condition-aware view of a Service's EndpointSlice
// endpoints. Readiness is tri-state and preserved: an endpoint whose ready
// condition is absent is unknown, never confirmed ready. Serving and
// terminating state are kept separate from readiness.
type endpointBackendSet struct {
	Ready       map[string]bool
	NotReady    map[string]bool
	Unknown     map[string]bool
	Terminating map[string]bool
	Serving     map[string]bool
	Unresolved  []string
}

// hasUnknownState reports whether any endpoint's service state is unknown or in
// transition. Such a slice cannot be used to confirm a backend mismatch.
func (s endpointBackendSet) hasUnknownState() bool {
	return len(s.Unknown) > 0 || len(s.Terminating) > 0 || len(s.Unresolved) > 0
}

func endpointSliceBackends(slices []manifest.Resource) endpointBackendSet {
	out := endpointBackendSet{
		Ready:       map[string]bool{},
		NotReady:    map[string]bool{},
		Unknown:     map[string]bool{},
		Terminating: map[string]bool{},
		Serving:     map[string]bool{},
	}
	for _, s := range slices {
		eps, _ := s.Raw["endpoints"].([]any)
		for _, e := range eps {
			em, ok := e.(map[string]any)
			if !ok {
				continue
			}
			key, resolved := endpointTargetKey(em, s)
			if !resolved {
				out.Unresolved = append(out.Unresolved, key)
				continue
			}
			if terminating, ok := em["terminating"].(bool); ok && terminating {
				out.Terminating[key] = true
				continue
			}
			ready, hasReady := em["ready"].(bool)
			if !hasReady {
				out.Unknown[key] = true
				continue
			}
			if !ready {
				out.NotReady[key] = true
				continue
			}
			if serving, hasServing := em["serving"].(bool); hasServing && !serving {
				// Ready but not serving is contradictory for a live endpoint; do
				// not report it as a confirmed healthy backend.
				out.Unknown[key] = true
				continue
			}
			out.Ready[key] = true
			out.Serving[key] = true
		}
	}
	sort.Strings(out.Unresolved)
	return out
}

// endpointTargetKey resolves an endpoint's targetRef to a namespace/name key.
// Unresolvable or non-Pod targets are returned as an evidence string so callers
// can keep the comparison inconclusive.
func endpointTargetKey(em map[string]any, slice manifest.Resource) (string, bool) {
	tr, hasTR := em["targetRef"].(map[string]any)
	if !hasTR {
		return manifestRef(slice) + "#missing-targetRef", false
	}
	kind := stringValue(tr["kind"])
	name := stringValue(tr["name"])
	ns := stringValue(tr["namespace"])
	if ns == "" {
		ns = slice.Namespace
	}
	if kind == "" || name == "" {
		return manifestRef(slice) + "#incomplete-targetRef", false
	}
	if !strings.EqualFold(kind, "Pod") {
		return ns + "/" + kind + "/" + name, false
	}
	return ns + "/" + name, true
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
