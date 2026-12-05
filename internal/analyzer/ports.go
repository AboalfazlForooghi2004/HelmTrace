package analyzer

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

type PortConsistencyAnalyzer struct{}

func NewPortConsistencyAnalyzer() *PortConsistencyAnalyzer { return &PortConsistencyAnalyzer{} }

func (a *PortConsistencyAnalyzer) Name() string { return "port-consistency" }

func (a *PortConsistencyAnalyzer) Analyze(_ context.Context, input Input) ([]findings.Finding, []findings.CheckResult, error) {
	if input.Inventory == nil {
		return nil, []findings.CheckResult{{Name: a.Name(), Status: findings.CheckFailed, VerificationMethod: findings.VerificationStatic, Reason: "missing manifest inventory", Error: "inventory is nil"}}, nil
	}

	services, workloads := collectSelectorResources(input.Inventory.Resources)
	var findingsOut []findings.Finding

	for _, svc := range services {
		selector := serviceSelector(svc)
		svcNS := namespaceFor(svc, input.Namespace)
		spec, _ := svc.Raw["spec"].(map[string]any)
		ports, _ := spec["ports"].([]any)
		if len(selector) == 0 {
			// selector empty/missing handled by selector analyzer; port checks are not verifiable.
			continue
		}

		var matched []podTemplate
		for _, wl := range workloads {
			if namespaceFor(wl.Resource, input.Namespace) != svcNS {
				continue
			}
			if selectorMatches(selector, wl.PodLabels) {
				matched = append(matched, wl)
			}
		}
		if len(matched) == 0 {
			continue
		}

		for _, p := range ports {
			pm, ok := p.(map[string]any)
			if !ok {
				continue
			}
			svcPortName := stringValue(pm["name"])
			svcPort := intValue(pm["port"])
			protocol := strings.ToUpper(stringValue(pm["protocol"]))
			if protocol == "" {
				protocol = "TCP"
			}
			targetPortRaw, hasTarget := pm["targetPort"]
			targetPortName := ""
			targetPortNum := 0
			targetIsNamed := false
			if !hasTarget || targetPortRaw == nil {
				targetPortNum = svcPort
			} else {
				switch v := targetPortRaw.(type) {
				case string:
					if v == "" {
						targetPortNum = svcPort
					} else if n := parseIntString(v); n > 0 {
						targetPortNum = n
					} else {
						targetIsNamed = true
						targetPortName = v
					}
				case int, int32, int64, float64, float32:
					targetPortNum = intValue(v)
				default:
					targetPortNum = svcPort
				}
			}

			type matchInfo struct {
				workload  manifest.Resource
				container string
				portName  string
				portNum   int32
				protocol  string
			}
			var matches []matchInfo
			for _, wl := range matched {
				for _, c := range wl.Containers {
					for _, cp := range c.Ports {
						if targetIsNamed {
							if cp.Name == targetPortName && cp.Protocol == protocol {
								matches = append(matches, matchInfo{workload: wl.Resource, container: c.Name, portName: cp.Name, portNum: cp.ContainerPort, protocol: cp.Protocol})
							}
						} else {
							if int(cp.ContainerPort) == targetPortNum && cp.Protocol == protocol {
								matches = append(matches, matchInfo{workload: wl.Resource, container: c.Name, portName: cp.Name, portNum: cp.ContainerPort, protocol: cp.Protocol})
							}
						}
					}
				}
			}

			targetDesc := fmt.Sprintf("%d", targetPortNum)
			if targetIsNamed {
				targetDesc = targetPortName
			}
			portDesc := fmt.Sprintf("servicePort=%d targetPort=%s protocol=%s", svcPort, targetDesc, protocol)
			if svcPortName != "" {
				portDesc = fmt.Sprintf("servicePortName=%s %s", svcPortName, portDesc)
			}
			matchedWorkloads := make([]string, 0, len(matched))
			for _, wl := range matched {
				matchedWorkloads = append(matchedWorkloads, manifestRef(wl.Resource))
			}
			sort.Strings(matchedWorkloads)

			if len(matches) == 0 {
				evidence := fmt.Sprintf("service=%s namespace=%s %s matchedWorkloads=%s declaredContainerPorts=[]; no declared container port matches target; runtime listening not verified", manifestRef(svc), svcNS, portDesc, strings.Join(matchedWorkloads, ", "))
				// include declared ports for context
				decl := declaredPortsSummary(matched)
				evidence = strings.Replace(evidence, "declaredContainerPorts=[]", "declaredContainerPorts=["+decl+"]", 1)
				ruleID := "HT-PORT-001"
				title := "Service targetPort not declared by matched rendered containers"
				if targetIsNamed {
					ruleID = "HT-PORT-002"
					title = "Service named targetPort not declared by matched rendered containers"
				}
				findingsOut = append(findingsOut, findings.Finding{
					RuleID: ruleID, Title: title,
					Severity: findings.SeverityMedium, Category: findings.CategoryMisconfig, Source: "HelmTrace",
					VerificationMethod: findings.VerificationStatic, VerificationStatus: findings.StatusConfirmed,
					EvidenceSource: evidenceSource(svc), Resource: resourceRef(svc, ""),
					Description:    "Rendered Service port/targetPort does not match any declared container port on matched rendered workload pod templates. This is static declared-port analysis only.",
					Evidence:       evidence,
					Recommendation: "Align Service targetPort with a declared containerPort name/number and protocol on the intended workload, and verify runtime listening when runtime evidence is available.",
					Confidence:     findings.ConfidenceHigh,
				})
				continue
			}

			// Ambiguous multi-workload or multi-container resolution
			uniqWorkloads := map[string]bool{}
			uniqContainers := map[string]bool{}
			for _, m := range matches {
				uniqWorkloads[manifestRef(m.workload)] = true
				uniqContainers[manifestRef(m.workload)+"#"+m.container] = true
			}
			if len(uniqWorkloads) > 1 || len(uniqContainers) > 1 {
				matchRefs := make([]string, 0, len(matches))
				for _, m := range matches {
					matchRefs = append(matchRefs, fmt.Sprintf("%s container=%s port=%d/%s name=%s", manifestRef(m.workload), m.container, m.portNum, m.protocol, m.portName))
				}
				sort.Strings(matchRefs)
				findingsOut = append(findingsOut, findings.Finding{
					RuleID: "HT-PORT-003", Title: "Service targetPort resolution is ambiguous in rendered manifests",
					Severity: findings.SeverityLow, Category: findings.CategoryMisconfig, Source: "HelmTrace",
					VerificationMethod: findings.VerificationStatic, VerificationStatus: findings.StatusInferred,
					EvidenceSource: evidenceSource(svc), Resource: resourceRef(svc, ""),
					Description:    "Rendered Service targetPort resolves to multiple declared container ports across matched workloads or containers. Static analysis cannot determine the intended single backend port mapping.",
					Evidence:       fmt.Sprintf("service=%s namespace=%s %s matchingDeclaredPorts=%s; runtime listening not verified", manifestRef(svc), svcNS, portDesc, strings.Join(matchRefs, "; ")),
					Recommendation: "Ensure Service selectors and targetPorts resolve unambiguously to intended container ports.",
					Confidence:     findings.ConfidenceMedium,
				})
			}
		}
	}

	checks := []findings.CheckResult{
		{Name: a.Name(), Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic, Reason: fmt.Sprintf("analyzed %d rendered Services for declared port consistency", len(services))},
		{Name: "port-runtime-listening", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Required: false, Reason: "runtime listening not verified: no runtime socket evidence was supplied for this analysis"},
	}
	return findingsOut, checks, nil
}

func parseIntString(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func declaredPortsSummary(workloads []podTemplate) string {
	var parts []string
	for _, wl := range workloads {
		for _, c := range wl.Containers {
			for _, p := range c.Ports {
				name := p.Name
				if name == "" {
					name = "-"
				}
				parts = append(parts, fmt.Sprintf("%s:%s=%d/%s", manifestRef(wl.Resource), c.Name, p.ContainerPort, name+"/"+p.Protocol))
			}
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}
