package analyzer

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

type CoreSecurityAnalyzer struct{}

func NewCoreSecurityAnalyzer() *CoreSecurityAnalyzer { return &CoreSecurityAnalyzer{} }

func (a *CoreSecurityAnalyzer) Name() string { return "core-security-rules" }

func (a *CoreSecurityAnalyzer) Analyze(_ context.Context, input Input) ([]findings.Finding, []findings.CheckResult, error) {
	if input.Inventory == nil {
		return nil, []findings.CheckResult{{Name: a.Name(), Status: findings.CheckFailed, VerificationMethod: findings.VerificationStatic, Reason: "missing manifest inventory", Error: "inventory is nil"}}, nil
	}
	var out []findings.Finding
	checked := 0
	for _, r := range input.Inventory.Resources {
		pt, ok := extractPodTemplate(r)
		if !ok || !pt.IsWorkloadPod {
			continue
		}
		checked++
		podSpec := podSpecFromResource(r)
		out = append(out, analyzePodSecurity(r, pt, podSpec)...)
		for _, c := range pt.Containers {
			out = append(out, analyzeContainerSecurity(r, c)...)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RuleID != out[j].RuleID {
			return out[i].RuleID < out[j].RuleID
		}
		if out[i].Resource.Name != out[j].Resource.Name {
			return out[i].Resource.Name < out[j].Resource.Name
		}
		return out[i].Resource.Container < out[j].Resource.Container
	})
	return out, []findings.CheckResult{{Name: a.Name(), Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic, Reason: fmt.Sprintf("evaluated %d rendered pod/workload resources", checked)}}, nil
}

func podSpecFromResource(r manifest.Resource) map[string]any {
	kind := strings.ToLower(r.Kind)
	switch kind {
	case "pod":
		spec, _ := r.Raw["spec"].(map[string]any)
		return spec
	case "cronjob":
		spec, _ := r.Raw["spec"].(map[string]any)
		jobTmpl, _ := spec["jobTemplate"].(map[string]any)
		jobSpec, _ := jobTmpl["spec"].(map[string]any)
		tmpl, _ := jobSpec["template"].(map[string]any)
		podSpec, _ := tmpl["spec"].(map[string]any)
		return podSpec
	default:
		spec, _ := r.Raw["spec"].(map[string]any)
		tmpl, _ := spec["template"].(map[string]any)
		podSpec, _ := tmpl["spec"].(map[string]any)
		return podSpec
	}
}

func analyzePodSecurity(r manifest.Resource, pt podTemplate, podSpec map[string]any) []findings.Finding {
	var out []findings.Finding
	if boolTrue(podSpec["hostNetwork"]) {
		out = append(out, makeFinding("HT-SEC-005", "hostNetwork is enabled", findings.SeverityHigh, r, "", "Pod spec enables hostNetwork=true.", "spec.hostNetwork=true", "Disable hostNetwork unless there is a strict node-network requirement."))
	}
	if boolTrue(podSpec["hostPID"]) {
		out = append(out, makeFinding("HT-SEC-006", "hostPID is enabled", findings.SeverityHigh, r, "", "Pod spec enables hostPID=true.", "spec.hostPID=true", "Disable hostPID unless required and tightly controlled."))
	}
	if boolTrue(podSpec["hostIPC"]) {
		out = append(out, makeFinding("HT-SEC-007", "hostIPC is enabled", findings.SeverityHigh, r, "", "Pod spec enables hostIPC=true.", "spec.hostIPC=true", "Disable hostIPC unless required and tightly controlled."))
	}
	if vols, ok := podSpec["volumes"].([]any); ok {
		for _, v := range vols {
			vm, ok := v.(map[string]any)
			if !ok {
				continue
			}
			if hp, ok := vm["hostPath"].(map[string]any); ok {
				path := stringValue(hp["path"])
				name := stringValue(vm["name"])
				ev := fmt.Sprintf("volume=%s hostPath.path=%s", name, path)
				out = append(out, makeFinding("HT-SEC-008", "hostPath volume is configured", findings.SeverityHigh, r, "", "Pod spec configures a hostPath volume, exposing node filesystem paths to the workload.", ev, "Avoid hostPath volumes; use PVCs or other safer volume types unless node access is strictly required."))
			}
		}
	}
	// runAsNonRoot at pod level missing/false is evaluated in container context too; emit pod-level only when pod explicitly false and no container override true? Keep simple conservative: explicit false.
	if podSC, ok := podSpec["securityContext"].(map[string]any); ok {
		if b, ok := boolValue(podSC["runAsNonRoot"]); ok && !b {
			out = append(out, makeFinding("HT-SEC-002", "runAsNonRoot is explicitly disabled", findings.SeverityMedium, r, "", "Pod securityContext explicitly sets runAsNonRoot=false.", "spec.securityContext.runAsNonRoot=false", "Set runAsNonRoot=true and use a non-root user where possible."))
		}
		if runAsUser, ok := podSC["runAsUser"]; ok && intValue(runAsUser) == 0 {
			out = append(out, makeFinding("HT-SEC-003", "Pod is configured to run as root user", findings.SeverityMedium, r, "", "Pod securityContext sets runAsUser=0.", "spec.securityContext.runAsUser=0", "Run workloads as a non-root user (runAsUser != 0) unless strictly required."))
		}
	}
	_ = pt
	return out
}

func analyzeContainerSecurity(r manifest.Resource, c containerSpec) []findings.Finding {
	var out []findings.Finding
	sc := c.SecurityContext
	if boolTrue(sc["privileged"]) {
		out = append(out, makeFinding("HT-SEC-001", "Container is privileged", findings.SeverityCritical, r, c.Name, "Container securityContext enables privileged mode.", fmt.Sprintf("container=%s securityContext.privileged=true", c.Name), "Disable privileged mode; grant only specific Linux capabilities if needed."))
	}
	if b, ok := boolValue(sc["allowPrivilegeEscalation"]); ok && b {
		out = append(out, makeFinding("HT-SEC-004", "Privilege escalation is allowed", findings.SeverityHigh, r, c.Name, "Container securityContext allows privilege escalation.", fmt.Sprintf("container=%s securityContext.allowPrivilegeEscalation=true", c.Name), "Set allowPrivilegeEscalation=false unless explicitly required."))
	}
	if b, ok := boolValue(sc["runAsNonRoot"]); ok && !b {
		out = append(out, makeFinding("HT-SEC-002", "runAsNonRoot is explicitly disabled", findings.SeverityMedium, r, c.Name, "Container securityContext explicitly sets runAsNonRoot=false.", fmt.Sprintf("container=%s securityContext.runAsNonRoot=false", c.Name), "Set runAsNonRoot=true and use a non-root user where possible."))
	}
	if runAsUser, ok := sc["runAsUser"]; ok && intValue(runAsUser) == 0 {
		out = append(out, makeFinding("HT-SEC-003", "Container is configured to run as root user", findings.SeverityMedium, r, c.Name, "Container securityContext sets runAsUser=0.", fmt.Sprintf("container=%s securityContext.runAsUser=0", c.Name), "Run containers as a non-root user (runAsUser != 0) unless strictly required."))
	}
	if caps, ok := sc["capabilities"].(map[string]any); ok {
		if add, ok := caps["add"].([]any); ok {
			for _, cap := range add {
				capS := strings.ToUpper(stringValue(cap))
				if isDangerousCapability(capS) {
					out = append(out, makeFinding("HT-SEC-009", "Dangerous Linux capability added", findings.SeverityHigh, r, c.Name, "Container adds a dangerous Linux capability.", fmt.Sprintf("container=%s securityContext.capabilities.add includes %s", c.Name, capS), "Remove dangerous capabilities; grant only minimal required capabilities."))
				}
			}
		}
	}
	return out
}

func boolTrue(v any) bool {
	b, ok := v.(bool)
	return ok && b
}

func isDangerousCapability(cap string) bool {
	switch strings.ToUpper(strings.TrimSpace(cap)) {
	case "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "DAC_OVERRIDE", "SETUID", "SETGID", "BPF", "PERFMON":
		return true
	default:
		return false
	}
}

func makeFinding(ruleID, title string, severity findings.Severity, r manifest.Resource, container, description, evidence, recommendation string) findings.Finding {
	return findings.Finding{
		RuleID:             ruleID,
		Title:              title,
		Severity:           severity,
		Category:           findings.CategorySecurity,
		Source:             "HelmTrace",
		VerificationMethod: findings.VerificationStatic,
		VerificationStatus: findings.StatusConfirmed,
		EvidenceSource:     evidenceSource(r),
		Resource:           resourceRef(r, container),
		Description:        description,
		Evidence:           evidence,
		Recommendation:     recommendation,
		Confidence:         findings.ConfidenceHigh,
	}
}
