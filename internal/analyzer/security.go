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
			out = append(out, analyzeContainerSecurity(r, c, podSpec)...)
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

func analyzePodSecurity(r manifest.Resource, _ podTemplate, podSpec map[string]any) []findings.Finding {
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
	return out
}

func analyzeContainerSecurity(r manifest.Resource, c containerSpec, podSpec map[string]any) []findings.Finding {
	var out []findings.Finding
	sc := c.SecurityContext
	podSC, _ := podSpec["securityContext"].(map[string]any)

	if boolTrue(sc["privileged"]) {
		out = append(out, makeFinding("HT-SEC-001", "Container is privileged", findings.SeverityCritical, r, c.Name, "Container securityContext enables privileged mode.", fmt.Sprintf("container=%s securityContext.privileged=true", c.Name), "Disable privileged mode; grant only specific Linux capabilities if needed."))
	}
	if b, ok := boolValue(sc["allowPrivilegeEscalation"]); ok && b {
		out = append(out, makeFinding("HT-SEC-004", "Privilege escalation is explicitly allowed", findings.SeverityHigh, r, c.Name, "Container securityContext explicitly allows privilege escalation.", fmt.Sprintf("container=%s securityContext.allowPrivilegeEscalation=true", c.Name), "Set allowPrivilegeEscalation=false unless explicitly required."))
	}

	// Effective runAsNonRoot: container overrides pod.
	if eff, ok, src := effectiveBool(podSC, sc, "runAsNonRoot"); ok && !eff {
		ev := fmt.Sprintf("container=%s effective runAsNonRoot=false (%s)", c.Name, src)
		out = append(out, makeFinding("HT-SEC-002", "runAsNonRoot is explicitly disabled", findings.SeverityMedium, r, c.Name, "Effective security context explicitly sets runAsNonRoot=false.", ev, "Set runAsNonRoot=true and use a non-root user where possible."))
	}
	// Effective runAsUser: container overrides pod.
	if eff, ok, src := effectiveInt64(podSC, sc, "runAsUser"); ok && eff == 0 {
		ev := fmt.Sprintf("container=%s effective runAsUser=0 (%s)", c.Name, src)
		out = append(out, makeFinding("HT-SEC-003", "Container is configured to run as root user", findings.SeverityMedium, r, c.Name, "Effective security context sets runAsUser=0.", ev, "Run containers as a non-root user (runAsUser != 0) unless strictly required."))
	}

	if caps, ok := sc["capabilities"].(map[string]any); ok {
		if add, ok := caps["add"].([]any); ok {
			for _, cap := range add {
				capS := normalizeCapability(stringValue(cap))
				if isDangerousCapability(capS) {
					out = append(out, makeFinding("HT-SEC-009", "Dangerous Linux capability added", findings.SeverityHigh, r, c.Name, "Container adds a dangerous Linux capability.", fmt.Sprintf("container=%s securityContext.capabilities.add includes %s", c.Name, capS), "Remove dangerous capabilities; grant only minimal required capabilities."))
				}
			}
		}
	}

	// Missing runAsNonRoot is a hardening observation, not proof that the
	// container runs as root: the image user is not known from manifests.
	_, runAsNonRootSet, _ := effectiveBool(podSC, sc, "runAsNonRoot")
	_, runAsUserSet, _ := effectiveInt64(podSC, sc, "runAsUser")
	if !runAsNonRootSet && !runAsUserSet {
		f := makeFinding("HT-SEC-012", "runAsNonRoot is not configured", findings.SeverityLow, r, c.Name,
			"Neither the pod nor container securityContext sets runAsNonRoot or runAsUser. Whether the container actually runs as root depends on the image and runtime defaults.",
			fmt.Sprintf("container=%s securityContext.runAsNonRoot missing; securityContext.runAsUser missing", c.Name),
			"Set runAsNonRoot=true (and a non-root runAsUser where appropriate) so the kubelet rejects root execution.")
		f.Category = findings.CategoryMisconfig
		f.VerificationStatus = findings.StatusInferred
		f.Confidence = findings.ConfidenceMedium
		out = append(out, f)
	}

	if name, found := hardcodedCredentialEnv(c.Raw); found {
		f := makeFinding("HT-SEC-010", "Credential-like value is embedded in the manifest", findings.SeverityMedium, r, c.Name,
			"A container environment variable with a credential-like name is set to a literal value in the rendered manifest. The value is intentionally not printed.",
			fmt.Sprintf("container=%s env.%s=<redacted literal value>", c.Name, name),
			"Use a Secret reference (env.valueFrom.secretKeyRef) or an external secret manager instead of embedding credentials in chart templates or values.")
		f.Confidence = findings.ConfidenceMedium
		out = append(out, f)
	}

	missing := missingResourceLimits(c.Raw)
	if len(missing) > 0 {
		f := makeFinding("HT-SEC-011", "Container resource requests and limits are not fully configured", findings.SeverityLow, r, c.Name,
			"The container does not declare both complete resource requests and complete resource limits. missing resources lists only the requests or limits object that is absent or empty; it does not validate individual CPU or memory values. This is a reliability and hardening observation; it does not prove the workload is currently unhealthy.",
			fmt.Sprintf("container=%s missing resources=%s; set CPU and memory requests and limits to bound scheduling and consumption", c.Name, strings.Join(missing, ",")),
			"Set CPU and memory requests/limits appropriate for the workload to bound resource consumption.")
		f.Category = findings.CategoryReliability
		f.Confidence = findings.ConfidenceMedium
		out = append(out, f)
	}
	return out
}

func hardcodedCredentialEnv(raw map[string]any) (string, bool) {
	if raw == nil {
		return "", false
	}
	env, ok := raw["env"].([]any)
	if !ok {
		return "", false
	}
	for _, item := range env {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name := stringValue(m["name"])
		value, hasValue := m["value"].(string)
		if name == "" || !hasValue || strings.TrimSpace(value) == "" {
			continue
		}
		if credentialLikeName(name) {
			return name, true
		}
	}
	return "", false
}

func credentialLikeName(name string) bool {
	upper := strings.ToUpper(name)
	replacer := strings.NewReplacer("-", "_", ".", "_", "/", "_")
	upper = replacer.Replace(upper)
	tokens := strings.FieldsFunc(upper, func(r rune) bool { return r == '_' || r == ' ' })
	for _, t := range tokens {
		switch t {
		case "PASSWORD", "PASSWD", "SECRET", "SECRETS", "TOKEN", "CREDENTIAL", "CREDENTIALS", "APIKEY":
			return true
		}
	}
	for _, compound := range []string{"API_KEY", "ACCESS_KEY", "PRIVATE_KEY", "SECRET_KEY", "AUTH_TOKEN"} {
		if strings.Contains(upper, compound) {
			return true
		}
	}
	return false
}

func missingResourceLimits(raw map[string]any) []string {
	if raw == nil {
		return []string{"limits"}
	}
	resources, _ := raw["resources"].(map[string]any)
	if resources == nil {
		return []string{"limits"}
	}
	var missing []string
	if !hasNonEmptyMap(resources["requests"]) {
		missing = append(missing, "requests")
	}
	if !hasNonEmptyMap(resources["limits"]) {
		missing = append(missing, "limits")
	}
	return missing
}

func hasNonEmptyMap(v any) bool {
	m, ok := v.(map[string]any)
	return ok && len(m) > 0
}

func effectiveBool(podSC, containerSC map[string]any, key string) (value bool, ok bool, source string) {
	if containerSC != nil {
		if v, exists := boolValue(containerSC[key]); exists {
			return v, true, "container.securityContext." + key
		}
	}
	if podSC != nil {
		if v, exists := boolValue(podSC[key]); exists {
			return v, true, "pod.securityContext." + key
		}
	}
	return false, false, ""
}

func effectiveInt64(podSC, containerSC map[string]any, key string) (value int64, ok bool, source string) {
	if containerSC != nil {
		if raw, exists := containerSC[key]; exists {
			if v, valid := int64Value(raw); valid {
				return v, true, "container.securityContext." + key
			}
			// A present but malformed value is not a valid setting. Do not
			// convert it to 0, which would falsely claim root execution.
		}
	}
	if podSC != nil {
		if raw, exists := podSC[key]; exists {
			if v, valid := int64Value(raw); valid {
				return v, true, "pod.securityContext." + key
			}
		}
	}
	return 0, false, ""
}

func int64Value(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case float64:
		if n != float64(int64(n)) {
			return 0, false
		}
		return int64(n), true
	case float32:
		if n != float32(int64(n)) {
			return 0, false
		}
		return int64(n), true
	default:
		return 0, false
	}
}

func boolTrue(v any) bool {
	b, ok := v.(bool)
	return ok && b
}

// normalizeCapability returns the capability name in the form Kubernetes
// documents (SYS_ADMIN). Container runtimes such as containerd add the CAP_
// prefix only when it is missing, so CAP_SYS_ADMIN grants the same capability
// as SYS_ADMIN and must be matched the same way. Matching was already
// case-insensitive.
func normalizeCapability(cap string) string {
	return strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(cap)), "CAP_")
}

func isDangerousCapability(cap string) bool {
	switch normalizeCapability(cap) {
	case "ALL", "SYS_ADMIN", "NET_ADMIN", "NET_RAW", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "DAC_OVERRIDE", "SETUID", "SETGID", "BPF", "PERFMON":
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
