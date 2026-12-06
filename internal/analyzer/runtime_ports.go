package analyzer

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/collector/runtime"
	"github.com/helmtrace/helmtrace/internal/findings"
)

// RuntimePortAnalyzer correlates exported runtime listening-socket observations
// with declared container ports and Service configuration.
//
// It only reports what the evidence shows. Observations are listener sockets
// from a real runtime source; client-side and ephemeral source ports are
// retained for context but never reported as exposed listeners. When runtime
// evidence is unavailable the analyzer reports skipped checks with the exact
// requirement instead of a clean result.
type RuntimePortAnalyzer struct{}

func NewRuntimePortAnalyzer() *RuntimePortAnalyzer { return &RuntimePortAnalyzer{} }

func (a *RuntimePortAnalyzer) Name() string { return "runtime-port-analysis" }

const (
	ruleUndeclaredListener = "HT-PORT-004"
	ruleMissingListener    = "HT-PORT-005"
	ruleDynamicListener    = "HT-PORT-006"
)

func (a *RuntimePortAnalyzer) Analyze(_ context.Context, input Input) ([]findings.Finding, []findings.CheckResult, error) {
	ev := input.RuntimeEvidence
	if ev == nil || len(ev.Samples) == 0 {
		reason := strings.TrimSpace(input.RuntimeReason)
		if reason == "" {
			reason = runtimeEvidenceUnavailableReason(input)
		}
		return nil, []findings.CheckResult{
			{Name: a.Name(), Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Reason: reason},
			{Name: "runtime-port-missing-listeners", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Reason: "declared-port listener comparison not performed: " + reason},
			{Name: "runtime-port-dynamics", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Reason: "listener change detection not performed: " + reason},
		}, nil
	}

	pods := collectLivePodTargets(input)
	if len(pods) == 0 {
		reason := "runtime evidence present but no live Pod inventory to correlate observations; undeclared/missing listener findings require live Kubernetes Pod data"
		return nil, []findings.CheckResult{
			{Name: a.Name(), Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Reason: reason},
			{Name: "runtime-port-missing-listeners", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Reason: reason},
			{Name: "runtime-port-dynamics", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Reason: reason},
		}, nil
	}

	podByKey := map[string]livePodTarget{}
	for _, p := range pods {
		podByKey[p.Namespace+"/"+p.Name] = p
	}
	sampleCount := len(ev.Samples)
	containerObserved := map[string]bool{} // ns/pod/container
	podObserved := map[string]bool{}

	// Coverage records are authoritative when present: a container that was
	// fully inspected with zero listeners is different from one that was never
	// inspected. Exported file evidence has no coverage records, so the
	// observation-based fallback keeps that path working unchanged.
	hasCoverage := false
	containerSampleCovered := map[string]map[string]map[string]bool{}
	podCoverageSamples := map[string]map[string]bool{}
	podSampleInspected := map[string]map[string]bool{}

	// Pod identity per sample is used by HT-PORT-006: presence and absence may
	// only be compared across samples of the same identifiable runtime target.
	podSampleUID := map[string]map[string]string{}
	podSampleObserved := map[string]map[string]bool{}

	recordSampleUID := func(podKey, sampleID, uid string) {
		if sampleID == "" || uid == "" {
			return
		}
		if podSampleUID[podKey] == nil {
			podSampleUID[podKey] = map[string]string{}
		}
		podSampleUID[podKey][sampleID] = uid
	}

	for _, coverage := range ev.Coverage() {
		if coverage.Scope == runtime.CoverageScopeNode {
			continue
		}
		hasCoverage = true
		podKey := coverage.Namespace + "/" + coverage.PodName
		if coverage.SampleID != "" {
			if podCoverageSamples[podKey] == nil {
				podCoverageSamples[podKey] = map[string]bool{}
			}
			podCoverageSamples[podKey][coverage.SampleID] = true
		}
		recordSampleUID(podKey, coverage.SampleID, coverage.PodUID)
		if coverage.EffectiveStatus() != runtime.CoverageInspected {
			continue
		}
		if coverage.SampleID != "" {
			if podSampleInspected[podKey] == nil {
				podSampleInspected[podKey] = map[string]bool{}
			}
			podSampleInspected[podKey][coverage.SampleID] = true
		}
		if coverage.Container == "" || coverage.SampleID == "" {
			continue
		}
		if containerSampleCovered[podKey] == nil {
			containerSampleCovered[podKey] = map[string]map[string]bool{}
		}
		if containerSampleCovered[podKey][coverage.SampleID] == nil {
			containerSampleCovered[podKey][coverage.SampleID] = map[string]bool{}
		}
		containerSampleCovered[podKey][coverage.SampleID][coverage.Container] = true
	}

	var out []findings.Finding
	listenerCount, clientCount, unmatched := 0, 0, 0
	// listener key: ns/pod/container/protocol/port -> sample id -> observation
	listenerSamples := map[string]map[string]runtime.Observation{}
	listenerPod := map[string]livePodTarget{}
	listenerDeclared := map[string]bool{}
	listenerDeclaredDesc := map[string]string{}

	for _, o := range ev.Observations() {
		podKey := o.Namespace + "/" + o.PodName
		podObserved[podKey] = true
		if o.Container != "" {
			containerObserved[podKey+"/"+o.Container] = true
		}
		if podSampleObserved[podKey] == nil {
			podSampleObserved[podKey] = map[string]bool{}
		}
		if o.SampleID != "" {
			podSampleObserved[podKey][o.SampleID] = true
		}
		recordSampleUID(podKey, o.SampleID, o.PodUID)
		if !o.IsListener() {
			clientCount++
			continue
		}
		listenerCount++
		pod, ok := podByKey[podKey]
		if !ok {
			unmatched++
			continue
		}
		declared, declaredDesc := declaredPortsMatch(pod, o.Container, o.Protocol, o.Port)
		key := podKey + "/" + o.Container + "/" + o.Protocol + "/" + strconv.Itoa(o.Port)
		if listenerSamples[key] == nil {
			listenerSamples[key] = map[string]runtime.Observation{}
		}
		listenerSamples[key][o.SampleID] = o
		listenerPod[key] = pod
		listenerDeclared[key] = declared
		listenerDeclaredDesc[key] = declaredDesc
	}

	// Emit one finding per unique undeclared listener, aggregating every sample
	// in which it was observed. This keeps repeated observations across samples
	// from producing duplicate findings.
	listenerKeys := make([]string, 0, len(listenerSamples))
	for k := range listenerSamples {
		listenerKeys = append(listenerKeys, k)
	}
	sort.Strings(listenerKeys)
	for _, key := range listenerKeys {
		if listenerDeclared[key] {
			continue
		}
		bySample := listenerSamples[key]
		latest := latestListenerObservation(bySample)
		pidText := "unknown"
		if latest.PID > 0 {
			pidText = strconv.Itoa(latest.PID)
		}
		pod := listenerPod[key]
		sampleIDs := sortedSampleIDs(bySample)
		svcRefs := serviceTargetsForPort(pod, latest.Container, latest.Protocol, latest.Port, input)
		classification := classifyListenerPort(latest.Port)
		networkScope := string(latest.NetworkScope)
		if networkScope == "" {
			networkScope = "pod"
		}
		evidence := fmt.Sprintf(
			"pod=%s/%s podUID=%s container=%s namespace=%s workload=%s observedListener=%s:%d/%s process=%s pid=%s socketInode=%s state=%s sample=%s samples=[%s] observedAt=%s collectionMethod=%s collector=%s declaredContainerPorts=[%s] serviceTargets=[%s] classification=%s listenerKind=server-socket node=%s networkNamespace=%s networkScope=%s; this is a live socket observation, not proof of external reachability",
			latest.Namespace, latest.PodName, valueOr(latest.PodUID, "unknown"), valueOr(latest.Container, "unknown"), latest.Namespace,
			pod.Owner, valueOr(latest.LocalAddress, "*"), latest.Port, latest.Protocol, valueOr(latest.Process, "unknown"), pidText,
			valueOr(latest.SocketInode, "unknown"), valueOr(latest.State, "unknown"), latest.SampleID, strings.Join(sampleIDs, ", "), formatObservationTime(latest), latest.CollectionMethod, latest.Collector,
			listenerDeclaredDesc[key], strings.Join(svcRefs, ", "), classification,
			valueOr(latest.NodeName, "unknown"), valueOr(latest.NetworkNamespace, "unknown"), networkScope,
		)
		out = append(out, findings.Finding{
			RuleID: ruleUndeclaredListener, Title: "Runtime listener is not declared in the container spec",
			Severity: findings.SeverityMedium, Category: findings.CategoryNetwork, Source: "HelmTrace",
			VerificationMethod: findings.VerificationRuntime, VerificationStatus: findings.StatusConfirmed,
			EvidenceSource: findings.EvidenceSource{Type: "runtime", Reference: latest.EvidenceSource.Reference, Detail: latest.EvidenceSource.Detail},
			Resource:       findings.ResourceRef{APIVersion: "v1", Kind: "Pod", Namespace: latest.Namespace, Name: latest.PodName, Container: latest.Container},
			Description:    "A listening socket was observed at runtime on a port that no container in this Pod declares. This is runtime evidence that a process is listening; it does not by itself prove external exposure, which depends on Service, NetworkPolicy, and network path configuration.",
			Evidence:       evidence,
			Recommendation: "Identify the listening process. Declare the port in the container spec if it is intentional and expected, or remove/disable the unexpected listener. Review Service and NetworkPolicy exposure for the port.",
			Confidence:     findings.ConfidenceHigh,
		})
	}

	// Declared container ports without an observed listener.
	//
	// Listener absence is only claimed for a container that actually produced
	// runtime observations. UDP/SCTP, host-network Pods, and containers without
	// container-level coverage are not evaluated, because a missing listener
	// cannot be distinguished from an unobservable one.
	declaredEvaluated, declaredUncovered, missingFindings := 0, 0, 0
	declaredNonTCP, declaredHostNetwork := 0, 0
	for _, pod := range pods {
		if pod.HostNetwork {
			for _, c := range pod.Containers {
				if c.Init || c.Ephemeral {
					continue
				}
				for _, cp := range c.Ports {
					if cp.ContainerPort > 0 && portProtocol(cp.Protocol) == "TCP" {
						declaredHostNetwork++
					}
				}
			}
			continue
		}
		want := serviceTargetPorts(pod, input)
		podKey := pod.Namespace + "/" + pod.Name
		seen := map[string]bool{}
		for _, c := range pod.Containers {
			if c.Init || c.Ephemeral {
				continue
			}
			for _, cp := range c.Ports {
				proto := portProtocol(cp.Protocol)
				if cp.ContainerPort <= 0 {
					continue
				}
				if proto != "TCP" {
					declaredNonTCP++
					continue
				}
				key := c.Name + "/" + proto + "/" + strconv.Itoa(int(cp.ContainerPort))
				if seen[key] {
					continue
				}
				seen[key] = true
				covered := podObserved[podKey] && containerObserved[podKey+"/"+c.Name]
				if hasCoverage {
					covered = containerCoverageComplete(pod, c.Name, podCoverageSamples, containerSampleCovered, podSampleObserved, podSampleUID)
				}
				if !covered {
					declaredUncovered++
					continue
				}
				declaredEvaluated++
				if listenerObservedForContainer(ev, pod, c.Name, proto, int(cp.ContainerPort)) {
					continue
				}
				missingFindings++
				dp, serviceTargeted := want[key]
				sev := findings.SeverityInfo
				status := findings.StatusInferred
				conf := findings.ConfidenceLow
				desc := "A container port is declared, and the container produced runtime socket observations in the sampled window, but no matching TCP listening socket was observed. This is reported as informational because a declared port may intentionally remain closed, be served by a proxy, or be bound dynamically."
				if serviceTargeted {
					sev = findings.SeverityLow
					status = findings.StatusConfirmed
					conf = findings.ConfidenceMedium
					desc = "A container port referenced by a Service targetPort is declared, the Pod was present in the runtime socket samples with container-level coverage, but no listening socket was observed on that port. Listener absence is confirmed only for the sampled window; proxy/sidecar indirection, UDP, and dynamically bound ports are excluded."
				}
				services := "none"
				if len(dp.Services) > 0 {
					services = strings.Join(dp.Services, ", ")
				}
				out = append(out, findings.Finding{
					RuleID: ruleMissingListener, Title: "Declared container port has no observed listener",
					Severity: sev, Category: findings.CategoryNetwork, Source: "HelmTrace",
					VerificationMethod: findings.VerificationRuntime, VerificationStatus: status,
					EvidenceSource: findings.EvidenceSource{Type: "runtime", Reference: ev.Reference, Detail: fmt.Sprintf("collector=%s method=%s samples=%d", ev.Source, ev.CollectionMethod, sampleCount)},
					Resource:       findings.ResourceRef{APIVersion: "v1", Kind: "Pod", Namespace: pod.Namespace, Name: pod.Name, Container: c.Name},
					Description:    desc,
					Evidence: fmt.Sprintf("pod=%s/%s namespace=%s container=%s workload=%s declaredPort=%d/%s serviceTarget=%t services=%s samples=%d sampledAt=%s observedListenersInContainer=[%s]; container-level runtime coverage present, so listener absence is claimed only for the sampled window",
						pod.Namespace, pod.Name, pod.Namespace, c.Name, pod.Owner, cp.ContainerPort, proto, serviceTargeted, services, sampleCount, formatEvidenceTimes(ev), observedListenerSummaryForContainer(ev, pod, c.Name)),
					Recommendation: "Confirm the workload is expected to listen on this port. If it should, investigate the container process, startup state, and Service targetPort resolution. If the port is intentionally unused, remove it from the container spec.",
					Confidence:     conf,
				})
			}
		}
	}

	// Listener changes across samples. Listener churn is only claimed when at
	// least two valid samples observed the same identifiable Pod (same UID)
	// and the Pod had runtime coverage in those samples.
	dynamicFindings, dynamicsInsufficient, dynamicsIdentityChanged, dynamicsIdentityMissing := 0, 0, 0, 0
	if sampleCount >= 2 {
		keys := make([]string, 0, len(listenerSamples))
		for k := range listenerSamples {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			bySample := listenerSamples[k]
			pod := listenerPod[k]
			podKey := pod.Namespace + "/" + pod.Name
			container := latestListenerObservation(bySample).Container
			validSamples := map[string]bool{}
			for sampleID := range podSampleObserved[podKey] {
				validSamples[sampleID] = true
			}
			for sampleID := range podSampleInspected[podKey] {
				if container != "" && !containerSampleCovered[podKey][sampleID][container] {
					continue
				}
				validSamples[sampleID] = true
			}
			if len(validSamples) < 2 {
				dynamicsInsufficient++
				continue
			}
			if len(podCoverageSamples[podKey]) > 0 {
				stable, missing := stablePodUID(podSampleUID[podKey], validSamples)
				if missing {
					dynamicsIdentityMissing++
					continue
				}
				if !stable {
					dynamicsIdentityChanged++
					continue
				}
			} else if len(distinctPodUIDs(podSampleUID[podKey], validSamples)) > 1 {
				dynamicsIdentityChanged++
				continue
			}
			present := make([]string, 0, len(bySample))
			var sampleIDs []string
			for _, s := range ev.Samples {
				sampleIDs = append(sampleIDs, s.ID)
			}
			absent := make([]string, 0, len(validSamples))
			var latest runtime.Observation
			for _, s := range ev.Samples {
				if !validSamples[s.ID] {
					continue
				}
				o, ok := bySample[s.ID]
				if !ok {
					absent = append(absent, s.ID)
					continue
				}
				present = append(present, s.ID)
				if latest.SampleID == "" || o.ObservedAt.After(latest.ObservedAt) {
					latest = o
				}
			}
			if len(absent) == 0 || latest.SampleID == "" {
				continue
			}
			sort.Strings(present)
			sort.Strings(absent)
			dynamicFindings++
			out = append(out, findings.Finding{
				RuleID: ruleDynamicListener, Title: "Listening socket changed across runtime samples",
				Severity: findings.SeverityInfo, Category: findings.CategoryNetwork, Source: "HelmTrace",
				VerificationMethod: findings.VerificationRuntime, VerificationStatus: findings.StatusConfirmed,
				EvidenceSource: findings.EvidenceSource{Type: "runtime", Reference: ev.Reference, Detail: fmt.Sprintf("collector=%s method=%s samples=%d", ev.Source, ev.CollectionMethod, sampleCount)},
				Resource:       findings.ResourceRef{APIVersion: "v1", Kind: "Pod", Namespace: latest.Namespace, Name: latest.PodName, Container: latest.Container},
				Description:    "A server listening socket was observed in some runtime samples but not others. This indicates listener churn during the sampling window (for example a restart, rollout, or dynamically bound port). It is informational and is not by itself a security defect.",
				Evidence: fmt.Sprintf("pod=%s/%s namespace=%s container=%s listener=%s:%d/%s process=%s samplesPresent=[%s] samplesAbsent=[%s] allSamples=[%s] observedAt=%s collectionMethod=%s; only server listener sockets are considered, client-side ephemeral ports are excluded",
					latest.Namespace, latest.PodName, latest.Namespace, valueOr(latest.Container, "unknown"), valueOr(latest.LocalAddress, "*"), latest.Port, latest.Protocol, valueOr(latest.Process, "unknown"),
					strings.Join(present, ", "), strings.Join(absent, ", "), strings.Join(sampleIDs, ", "), formatObservationTime(latest), latest.CollectionMethod),
				Recommendation: "Confirm the listener churn is expected for this workload. If the port should always be listening, investigate restarts and startup ordering.",
				Confidence:     findings.ConfidenceMedium,
			})
		}
	}

	sortFindingsByIDAndRef(out)

	analysisReason := fmt.Sprintf("correlated %d listener socket observations and %d client-side socket observations across %d runtime samples from %s (%s); client-side ephemeral ports are not treated as listeners; external reachability and CNI enforcement are not verified",
		listenerCount, clientCount, sampleCount, ev.Source, ev.CollectionMethod)
	if unmatched > 0 {
		analysisReason += fmt.Sprintf("; %d observations did not match a live Pod and were not used for findings", unmatched)
	}
	checks := []findings.CheckResult{
		{Name: a.Name(), Status: findings.CheckCompleted, VerificationMethod: findings.VerificationRuntime, Reason: analysisReason},
	}
	missingReason := fmt.Sprintf("evaluated %d declared TCP container ports across %d live Pods with container-level runtime coverage; %d findings", declaredEvaluated, len(pods), missingFindings)
	if declaredUncovered > 0 {
		missingReason += fmt.Sprintf("; %d declared TCP ports not evaluated because complete per-sample Pod/container coverage was unavailable (listener absence is not claimed)", declaredUncovered)
	}
	if declaredNonTCP > 0 {
		missingReason += fmt.Sprintf("; %d declared UDP/SCTP ports skipped because connectionless listeners are not reliably observable as listening sockets", declaredNonTCP)
	}
	if declaredHostNetwork > 0 {
		missingReason += fmt.Sprintf("; %d declared TCP ports on host-network Pods skipped because socket ownership cannot be attributed to the Pod", declaredHostNetwork)
	}
	if hasCoverage {
		if gaps := evidenceCoverageGaps(ev); gaps > 0 {
			missingReason += fmt.Sprintf("; %d runtime coverage target(s) were partial, failed, or skipped, so listener absence is not claimed for them", gaps)
		}
	}
	if declaredEvaluated == 0 && declaredUncovered == 0 && declaredNonTCP == 0 && declaredHostNetwork == 0 {
		missingReason = "no declared TCP container ports to compare (no live Pod declares a container port)"
	}
	checks = append(checks, findings.CheckResult{Name: "runtime-port-missing-listeners", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationRuntime, Reason: missingReason})

	dynamicsStatus := findings.CheckCompleted
	dynamicsReason := fmt.Sprintf("compared listener sockets across %d runtime samples; %d listener change findings", sampleCount, dynamicFindings)
	if sampleCount < 2 {
		dynamicsStatus = findings.CheckSkipped
		dynamicsReason = fmt.Sprintf("listener change detection requires at least 2 runtime samples; %d sample(s) provided", sampleCount)
	}
	if dynamicsInsufficient > 0 {
		dynamicsReason += fmt.Sprintf("; %d listener(s) not evaluated for churn because fewer than 2 valid samples observed the same Pod", dynamicsInsufficient)
	}
	if dynamicsIdentityChanged > 0 {
		dynamicsReason += fmt.Sprintf("; %d listener(s) not evaluated because the Pod UID changed between samples (restart or reschedule)", dynamicsIdentityChanged)
	}
	if dynamicsIdentityMissing > 0 {
		dynamicsReason += fmt.Sprintf("; %d listener(s) not evaluated because the Pod UID was unavailable in at least one sample", dynamicsIdentityMissing)
	}
	checks = append(checks, findings.CheckResult{Name: "runtime-port-dynamics", Status: dynamicsStatus, VerificationMethod: findings.VerificationRuntime, Reason: dynamicsReason})
	return out, checks, nil
}

type livePodTarget struct {
	Namespace   string
	Name        string
	UID         string
	Owner       string
	HostNetwork bool
	Labels      map[string]string
	Containers  []containerSpec
	Resource    manifest.Resource
}

func collectLivePodTargets(input Input) []livePodTarget {
	var resources []manifest.Resource
	resources = append(resources, input.LiveAllResources...)
	if len(resources) == 0 && input.LiveInventory != nil {
		resources = append(resources, input.LiveInventory.Resources...)
	}
	var out []livePodTarget
	for _, r := range resources {
		if !strings.EqualFold(r.Kind, "Pod") {
			continue
		}
		pt, ok := extractPodTemplate(r)
		if !ok {
			continue
		}
		t := livePodTarget{Namespace: r.Namespace, Name: r.Name, Labels: r.Labels, Containers: pt.Containers, Resource: r}
		if t.Namespace == "" {
			t.Namespace = input.Namespace
		}
		if t.Namespace == "" {
			t.Namespace = "default"
		}
		if spec, ok := r.Raw["spec"].(map[string]any); ok {
			if hn, ok := boolValue(spec["hostNetwork"]); ok {
				t.HostNetwork = hn
			}
		}
		if meta, ok := r.Raw["metadata"].(map[string]any); ok {
			t.UID = strings.TrimSpace(stringValue(meta["uid"]))
			if owners, ok := meta["ownerReferences"].([]any); ok && len(owners) > 0 {
				if om, ok := owners[0].(map[string]any); ok {
					t.Owner = fmt.Sprintf("%s/%s", valueOr(stringValue(om["kind"]), "Owner"), valueOr(stringValue(om["name"]), "unknown"))
				}
			}
		}
		if t.Owner == "" {
			t.Owner = "Pod/" + t.Name
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func declaredPortsMatch(pod livePodTarget, container, protocol string, port int) (bool, string) {
	var parts []string
	for _, c := range pod.Containers {
		if c.Init || c.Ephemeral {
			continue
		}
		if container != "" && c.Name != container {
			continue
		}
		for _, p := range c.Ports {
			proto := portProtocol(p.Protocol)
			name := p.Name
			if name == "" {
				name = "-"
			}
			parts = append(parts, fmt.Sprintf("%s:%d/%s name=%s", c.Name, p.ContainerPort, proto, name))
			if int(p.ContainerPort) == port && proto == protocol {
				return true, strings.Join(parts, ",")
			}
		}
	}
	sort.Strings(parts)
	if len(parts) == 0 {
		return false, ""
	}
	return false, strings.Join(parts, ",")
}

type declaredServicePort struct {
	Container string
	Port      int
	Protocol  string
	Services  []string
}

// serviceTargetPorts returns the container ports of this Pod that are the
// resolved target of a Service in the same namespace.
func serviceTargetPorts(pod livePodTarget, input Input) map[string]declaredServicePort {
	var resources []manifest.Resource
	resources = append(resources, input.LiveAllResources...)
	if len(resources) == 0 && input.LiveInventory != nil {
		resources = append(resources, input.LiveInventory.Resources...)
	}
	out := map[string]declaredServicePort{}
	for _, r := range resources {
		if !strings.EqualFold(r.Kind, "Service") || r.Namespace != pod.Namespace {
			continue
		}
		selector := serviceSelector(r)
		if len(selector) == 0 || !selectorMatches(selector, pod.Labels) {
			continue
		}
		spec, _ := r.Raw["spec"].(map[string]any)
		ports, _ := spec["ports"].([]any)
		for _, raw := range ports {
			pm, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			svcPort := intValue(pm["port"])
			protocol := strings.ToUpper(stringValue(pm["protocol"]))
			if protocol == "" {
				protocol = "TCP"
			}
			targetRaw, hasTarget := pm["targetPort"]
			targetName := ""
			targetNum := 0
			switch v := targetRaw.(type) {
			case string:
				if v != "" {
					if n := parseIntString(v); n > 0 {
						targetNum = n
					} else {
						targetName = v
					}
				}
			case int, int32, int64, float64:
				targetNum = intValue(v)
			}
			if !hasTarget || targetRaw == nil || (targetName == "" && targetNum == 0) {
				targetNum = svcPort
			}
			for _, c := range pod.Containers {
				if c.Init || c.Ephemeral {
					continue
				}
				for _, cp := range c.Ports {
					cpProto := portProtocol(cp.Protocol)
					if cpProto != protocol {
						continue
					}
					match := false
					if targetName != "" {
						match = cp.Name == targetName
					} else {
						match = int(cp.ContainerPort) == targetNum
					}
					if !match {
						continue
					}
					key := c.Name + "/" + cpProto + "/" + strconv.Itoa(int(cp.ContainerPort))
					dp := out[key]
					dp.Container = c.Name
					dp.Port = int(cp.ContainerPort)
					dp.Protocol = cpProto
					dp.Services = append(dp.Services, manifestRef(r))
					sort.Strings(dp.Services)
					out[key] = dp
				}
			}
		}
	}
	return out
}

func serviceTargetsForPort(pod livePodTarget, container, protocol string, port int, input Input) []string {
	want := serviceTargetPorts(pod, input)
	var out []string
	for _, dp := range want {
		if dp.Port != port || dp.Protocol != protocol {
			continue
		}
		if container != "" && dp.Container != container {
			continue
		}
		out = append(out, dp.Services...)
	}
	sort.Strings(out)
	return out
}

func containerCoverageComplete(pod livePodTarget, container string, podCoverageSamples map[string]map[string]bool, containerSampleCovered map[string]map[string]map[string]bool, podSampleObserved map[string]map[string]bool, podSampleUID map[string]map[string]string) bool {
	podKey := pod.Namespace + "/" + pod.Name
	knownSamples := map[string]bool{}
	for sampleID := range podCoverageSamples[podKey] {
		knownSamples[sampleID] = true
	}
	for sampleID := range podSampleObserved[podKey] {
		knownSamples[sampleID] = true
	}

	uids := map[string]bool{}
	for sampleID := range knownSamples {
		if uid := podSampleUID[podKey][sampleID]; uid != "" {
			uids[uid] = true
		}
	}
	if len(uids) > 1 {
		return false
	}
	if pod.UID != "" {
		for uid := range uids {
			if uid != pod.UID {
				return false
			}
		}
	}

	relevant := 0
	for sampleID := range knownSamples {
		if pod.UID != "" {
			if uid := podSampleUID[podKey][sampleID]; uid != "" && uid != pod.UID {
				continue
			}
		}
		relevant++
		if !containerSampleCovered[podKey][sampleID][container] {
			return false
		}
	}
	return relevant > 0
}

func listenerObservedForContainer(ev *runtime.Evidence, pod livePodTarget, container, protocol string, port int) bool {
	for _, o := range ev.Observations() {
		if !o.IsListener() || o.Namespace != pod.Namespace || o.PodName != pod.Name {
			continue
		}
		if pod.UID != "" && o.PodUID != "" && o.PodUID != pod.UID {
			continue
		}
		if o.Container != container && o.Container != "" {
			continue
		}
		if o.Port == port && strings.EqualFold(o.Protocol, protocol) {
			return true
		}
	}
	return false
}

func observedListenerSummaryForContainer(ev *runtime.Evidence, pod livePodTarget, container string) string {
	var parts []string
	for _, o := range ev.Observations() {
		if !o.IsListener() || o.Namespace != pod.Namespace || o.PodName != pod.Name || o.Container != container {
			continue
		}
		if pod.UID != "" && o.PodUID != "" && o.PodUID != pod.UID {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s:%d/%s", valueOr(o.LocalAddress, "*"), o.Port, o.Protocol))
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}

func sortedSampleIDs(bySample map[string]runtime.Observation) []string {
	ids := make([]string, 0, len(bySample))
	for id := range bySample {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func latestListenerObservation(bySample map[string]runtime.Observation) runtime.Observation {
	var latest runtime.Observation
	for _, id := range sortedSampleIDs(bySample) {
		o := bySample[id]
		if latest.SampleID == "" || o.ObservedAt.After(latest.ObservedAt) {
			latest = o
		}
	}
	return latest
}

func stablePodUID(bySample map[string]string, valid map[string]bool) (bool, bool) {
	var uid string
	for sampleID := range valid {
		current := bySample[sampleID]
		if current == "" {
			return false, true
		}
		if uid == "" {
			uid = current
			continue
		}
		if uid != current {
			return false, false
		}
	}
	return uid != "", false
}

// distinctPodUIDs returns the Pod UIDs observed in the given samples.
func distinctPodUIDs(bySample map[string]string, valid map[string]bool) []string {
	set := map[string]bool{}
	for sampleID := range valid {
		if uid := bySample[sampleID]; uid != "" {
			set[uid] = true
		}
	}
	out := make([]string, 0, len(set))
	for uid := range set {
		out = append(out, uid)
	}
	sort.Strings(out)
	return out
}

// evidenceCoverageGaps counts distinct runtime targets that were not fully
// inspected. Missing data must never be read as proof of absence.
func evidenceCoverageGaps(ev *runtime.Evidence) int {
	seen := map[string]bool{}
	gaps := 0
	for _, coverage := range ev.Coverage() {
		if coverage.EffectiveStatus() == runtime.CoverageInspected {
			continue
		}
		key := coverage.Scope.String() + "|" + coverage.NodeName + "|" + coverage.Namespace + "/" + coverage.PodName + "/" + coverage.Container
		if seen[key] {
			continue
		}
		seen[key] = true
		gaps++
	}
	return gaps
}

func formatEvidenceTimes(ev *runtime.Evidence) string {
	var parts []string
	for _, s := range ev.Samples {
		ts := "unknown"
		if !s.ObservedAt.IsZero() {
			ts = s.ObservedAt.UTC().Format("2006-01-02T15:04:05Z")
		}
		parts = append(parts, s.ID+"@"+ts)
	}
	return strings.Join(parts, ", ")
}

func formatObservationTime(o runtime.Observation) string {
	if o.ObservedAt.IsZero() {
		return "unknown"
	}
	return o.ObservedAt.UTC().Format("2006-01-02T15:04:05Z")
}

func valueOr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func portProtocol(p string) string {
	p = strings.ToUpper(strings.TrimSpace(p))
	if p == "" {
		return "TCP"
	}
	return p
}

// classifyListenerPort labels well-known administrative and debugging ports so
// evidence explains why a listener is interesting. It never changes the claim
// that the port is reachable.
func classifyListenerPort(port int) string {
	switch port {
	case 22, 23, 111, 2049, 2375, 2376, 4243, 5005, 6060, 9229:
		return "administrative-or-debugging-listener"
	case 6443, 10250, 10255, 10257, 10259:
		return "control-plane-listener"
	default:
		return "application-listener"
	}
}

// runtimeEvidenceUnavailableReason explains the exact requirement for runtime
// listening-socket verification. It never claims that a check passed, and it
// names a runtime agent visible in the live inventory when there is one, because
// the agent still has to export socket evidence for HelmTrace to read.
func runtimeEvidenceUnavailableReason(input Input) string {
	base := "runtime listening-socket verification requires an exported socket evidence document from a node-level runtime source (Tetragon, Falco, or equivalent); no runtime evidence was collected"
	if len(input.LiveAllResources) == 0 && input.LiveInventory == nil {
		base += "; local static scan has no live cluster access, so Pods cannot be correlated with runtime observations"
	} else if agents := detectedRuntimeAgents(input); len(agents) > 0 {
		base += "; runtime agent present in the live inventory: " + strings.Join(agents, ", ") + ", but its socket evidence must be exported to a file"
	}
	base += "; provide --runtime-evidence <file> or enable --runtime-native (opt-in native collection via pods/exec; requires pods/exec permission)"
	return base
}

// detectedRuntimeAgents lists runtime agents already present in the collected
// live inventory. Detection is name/image based and read-only; it does not mean
// the agent was queried or that its evidence was used.
func detectedRuntimeAgents(input Input) []string {
	var resources []manifest.Resource
	resources = append(resources, input.LiveAllResources...)
	if len(resources) == 0 && input.LiveInventory != nil {
		resources = append(resources, input.LiveInventory.Resources...)
	}
	seen := map[string]bool{}
	var out []string
	for _, r := range resources {
		kind := strings.ToLower(r.Kind)
		if kind != "daemonset" && kind != "deployment" && kind != "pod" && kind != "statefulset" && kind != "replicationcontroller" {
			continue
		}
		haystack := strings.ToLower(r.Name + " " + r.Labels["app.kubernetes.io/name"] + " " + r.Labels["app"])
		pt, _ := extractPodTemplate(r)
		for _, c := range pt.Containers {
			haystack += " " + strings.ToLower(c.Image)
		}
		for _, agent := range []string{"tetragon", "falco", "cilium-agent"} {
			if strings.Contains(haystack, agent) {
				ref := fmt.Sprintf("%s (%s)", manifestRef(r), agent)
				if !seen[ref] {
					seen[ref] = true
					out = append(out, ref)
				}
				break
			}
		}
	}
	sort.Strings(out)
	return out
}
