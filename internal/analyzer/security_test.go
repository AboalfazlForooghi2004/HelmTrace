package analyzer

import (
	"context"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

func TestSecurityAnalyzer_Privileged(t *testing.T) {
	r := deployWithSC("dep", "ns", map[string]any{"privileged": true})
	fnds, _, _ := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	f := findRule(fnds, "HT-SEC-001")
	if f == nil || f.Severity != findings.SeverityCritical {
		t.Fatalf("expected HT-SEC-001 critical, got %+v", fnds)
	}
}

func TestSecurityAnalyzer_HostNamespacesAndHostPath(t *testing.T) {
	r := deployWithPodSpec("dep", "ns", map[string]any{"hostNetwork": true, "hostPID": true, "hostIPC": true, "volumes": []any{map[string]any{"name": "hp", "hostPath": map[string]any{"path": "/var/run"}}}, "containers": []any{map[string]any{"name": "app", "image": "nginx"}}})
	fnds, _, _ := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	for _, rule := range []string{"HT-SEC-005", "HT-SEC-006", "HT-SEC-007", "HT-SEC-008"} {
		if !hasRule(fnds, rule) {
			t.Fatalf("missing %s in %+v", rule, fnds)
		}
	}
}

func TestSecurityAnalyzer_RunAsRootAndEscalation(t *testing.T) {
	r := deployWithSC("dep", "ns", map[string]any{"runAsUser": 0, "allowPrivilegeEscalation": true, "runAsNonRoot": false})
	fnds, _, _ := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	for _, rule := range []string{"HT-SEC-002", "HT-SEC-003", "HT-SEC-004"} {
		if !hasRule(fnds, rule) {
			t.Fatalf("missing %s in %+v", rule, fnds)
		}
	}
}

func TestSecurityAnalyzer_DangerousCapability(t *testing.T) {
	r := deployWithSC("dep", "ns", map[string]any{"capabilities": map[string]any{"add": []any{"SYS_ADMIN"}}})
	fnds, _, _ := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	if !hasRule(fnds, "HT-SEC-009") {
		t.Fatalf("expected HT-SEC-009, got %+v", fnds)
	}
}

func TestSecurityAnalyzer_Negative(t *testing.T) {
	r := deployWithSC("dep", "ns", map[string]any{"allowPrivilegeEscalation": false, "runAsNonRoot": true, "runAsUser": 1000, "capabilities": map[string]any{"drop": []any{"ALL"}}})
	fnds, _, _ := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	if len(fnds) != 0 {
		t.Fatalf("expected no findings, got %+v", fnds)
	}
}

func TestSecurityAnalyzer_PodRunAsNonRootFalseContainerTrue(t *testing.T) {
	r := deployWithPodSpec("dep", "ns", map[string]any{
		"securityContext": map[string]any{"runAsNonRoot": false},
		"containers":      []any{map[string]any{"name": "app", "image": "nginx", "securityContext": map[string]any{"runAsNonRoot": true}}},
	})
	fnds, _, _ := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	if hasRule(fnds, "HT-SEC-002") {
		t.Fatalf("container override should prevent HT-SEC-002: %+v", fnds)
	}
}

func TestSecurityAnalyzer_PodRunAsNonRootTrueContainerUnset(t *testing.T) {
	r := deployWithPodSpec("dep", "ns", map[string]any{
		"securityContext": map[string]any{"runAsNonRoot": true},
		"containers":      []any{map[string]any{"name": "app", "image": "nginx"}},
	})
	fnds, _, _ := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	if hasRule(fnds, "HT-SEC-002") {
		t.Fatalf("pod-level true should not trigger HT-SEC-002: %+v", fnds)
	}
}

func TestSecurityAnalyzer_ContainerPrivilegedOverridesPod(t *testing.T) {
	r := deployWithPodSpec("dep", "ns", map[string]any{
		"containers": []any{map[string]any{"name": "app", "image": "nginx", "securityContext": map[string]any{"privileged": true}}},
	})
	fnds, _, _ := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	if !hasRule(fnds, "HT-SEC-001") {
		t.Fatalf("expected HT-SEC-001: %+v", fnds)
	}
}

func TestSecurityAnalyzer_MissingValuesNotReportedAsExplicitFalse(t *testing.T) {
	r := deployWithSC("dep", "ns", map[string]any{})
	fnds, _, _ := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	if hasRule(fnds, "HT-SEC-002") || hasRule(fnds, "HT-SEC-004") {
		t.Fatalf("missing values must not be reported as explicit insecure: %+v", fnds)
	}
}

func deployWithSC(name, ns string, sc map[string]any) manifest.Resource {
	return deployWithPodSpec(name, ns, map[string]any{"containers": []any{map[string]any{
		"name":            "app",
		"image":           "nginx",
		"securityContext": sc,
		"resources": map[string]any{
			"requests": map[string]any{"cpu": "100m", "memory": "64Mi"},
			"limits":   map[string]any{"cpu": "200m", "memory": "128Mi"},
		},
	}}})
}
func deployWithPodSpec(name, ns string, podSpec map[string]any) manifest.Resource {
	return manifest.Resource{APIVersion: "apps/v1", Kind: "Deployment", Namespace: ns, Name: name, Source: manifest.SourceRef{TemplatePath: "templates/deploy.yaml"}, Raw: map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": name, "namespace": ns}, "spec": map[string]any{"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": name}}, "spec": podSpec}}}}
}

func TestSecurityAnalyzer_EmbeddedCredentialRedacted(t *testing.T) {
	r := deployWithPodSpec("dep", "ns", map[string]any{"containers": []any{map[string]any{
		"name": "app", "image": "nginx",
		"env":       []any{map[string]any{"name": "DB_PASSWORD", "value": "hunter2"}},
		"resources": map[string]any{"limits": map[string]any{"cpu": "100m"}},
	}}})
	fnds, _, _ := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	f := findRule(fnds, "HT-SEC-010")
	if f == nil {
		t.Fatalf("expected HT-SEC-010, got %+v", fnds)
	}
	if strings.Contains(f.Evidence, "hunter2") || strings.Contains(f.Description, "hunter2") {
		t.Fatalf("credential value leaked: %+v", f)
	}
}

func TestSecurityAnalyzer_NonCredentialEnvNotReported(t *testing.T) {
	r := deployWithPodSpec("dep", "ns", map[string]any{"containers": []any{map[string]any{
		"name": "app", "image": "nginx",
		"env":       []any{map[string]any{"name": "LOG_LEVEL", "value": "debug"}},
		"resources": map[string]any{"limits": map[string]any{"cpu": "100m"}},
	}}})
	fnds, _, _ := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	if hasRule(fnds, "HT-SEC-010") {
		t.Fatalf("unexpected HT-SEC-010: %+v", fnds)
	}
}

func TestSecurityAnalyzer_MissingResourceLimits(t *testing.T) {
	r := deployWithPodSpec("dep", "ns", map[string]any{"containers": []any{map[string]any{"name": "app", "image": "nginx"}}})
	fnds, _, _ := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	f := findRule(fnds, "HT-SEC-011")
	if f == nil || f.Severity != findings.SeverityLow || f.Category != findings.CategoryReliability {
		t.Fatalf("expected low reliability HT-SEC-011, got %+v", f)
	}
}

func TestSecurityAnalyzer_RunAsNonRootMissingIsLow(t *testing.T) {
	r := deployWithPodSpec("dep", "ns", map[string]any{"containers": []any{map[string]any{"name": "app", "image": "nginx"}}})
	fnds, _, _ := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	f := findRule(fnds, "HT-SEC-012")
	if f == nil || f.Severity != findings.SeverityLow || f.VerificationStatus != findings.StatusInferred {
		t.Fatalf("expected inferred low HT-SEC-012, got %+v", f)
	}
}

func TestSecurityAnalyzer_PodRunAsNonRootSuppressesMissing(t *testing.T) {
	r := deployWithPodSpec("dep", "ns", map[string]any{
		"securityContext": map[string]any{"runAsNonRoot": true},
		"containers":      []any{map[string]any{"name": "app", "image": "nginx"}},
	})
	fnds, _, _ := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	if hasRule(fnds, "HT-SEC-012") {
		t.Fatalf("unexpected HT-SEC-012: %+v", fnds)
	}
}

func TestSecurityAnalyzer_MalformedRunAsUserDoesNotClaimRoot(t *testing.T) {
	r := deployWithSC("dep", "ns", map[string]any{"runAsUser": "1000", "runAsNonRoot": true})
	fnds, _, _ := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	if hasRule(fnds, "HT-SEC-003") {
		t.Fatalf("non-numeric runAsUser must not be converted to root: %+v", fnds)
	}
}

func TestSecurityAnalyzer_MissingRunAsNonRootDoesNotClaimRuntimeRoot(t *testing.T) {
	r := deployWithSC("dep", "ns", map[string]any{})
	fnds, _, _ := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	if hasRule(fnds, "HT-SEC-003") {
		t.Fatalf("missing runAsNonRoot must not be reported as confirmed root execution: %+v", fnds)
	}
	f := findRule(fnds, "HT-SEC-012")
	if f == nil {
		t.Fatalf("expected inferred HT-SEC-012, got %+v", fnds)
	}
	if f.VerificationStatus != findings.StatusInferred || f.Confidence != findings.ConfidenceMedium {
		t.Fatalf("HT-SEC-012 must remain inferred/medium: %+v", f)
	}
}

func TestSecurityAnalyzer_AddAllCapabilityIsDangerous(t *testing.T) {
	r := deployWithSC("dep", "ns", map[string]any{"capabilities": map[string]any{"add": []any{"ALL"}}})
	fnds, _, _ := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	if !hasRule(fnds, "HT-SEC-009") {
		t.Fatalf("expected HT-SEC-009 for capabilities.add=ALL, got %+v", fnds)
	}
}

func TestSecurityAnalyzer_CapabilityPrefixAndCaseAreNormalized(t *testing.T) {
	for _, capName := range []string{"CAP_SYS_ADMIN", "cap_sys_admin", " sys_admin "} {
		r := deployWithSC("dep", "ns", map[string]any{"capabilities": map[string]any{"add": []any{capName}}})
		fnds, _, _ := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
		f := findRule(fnds, "HT-SEC-009")
		if f == nil {
			t.Fatalf("expected HT-SEC-009 for capabilities.add=%q, got %+v", capName, fnds)
		}
		if !strings.Contains(f.Evidence, "includes SYS_ADMIN") {
			t.Fatalf("evidence should name the normalized capability for %q: %s", capName, f.Evidence)
		}
	}
	r := deployWithSC("dep", "ns", map[string]any{"capabilities": map[string]any{"add": []any{"CAP_CHOWN"}}})
	fnds, _, _ := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	if hasRule(fnds, "HT-SEC-009") {
		t.Fatalf("CAP_CHOWN is not in the dangerous list: %+v", fnds)
	}
}

func TestSecurityAnalyzer_ResourceLimitFindingDescribesMissingFields(t *testing.T) {
	r := deployWithPodSpec("dep", "ns", map[string]any{"containers": []any{map[string]any{
		"name": "app", "image": "nginx",
		"resources": map[string]any{"limits": map[string]any{"cpu": "100m"}},
	}}})
	fnds, _, _ := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	f := findRule(fnds, "HT-SEC-011")
	if f == nil {
		t.Fatalf("expected HT-SEC-011, got %+v", fnds)
	}
	if !strings.Contains(f.Title, "resource requests and limits are not fully configured") || !strings.Contains(f.Evidence, "missing resources=requests") {
		t.Fatalf("finding must describe the missing resource fields: %+v", f)
	}
}

func rcWithPodSpec(name, ns string, podSpec map[string]any) manifest.Resource {
	return manifest.Resource{APIVersion: "v1", Kind: "ReplicationController", Namespace: ns, Name: name, Source: manifest.SourceRef{TemplatePath: "templates/rc.yaml"}, Raw: map[string]any{"apiVersion": "v1", "kind": "ReplicationController", "metadata": map[string]any{"name": name, "namespace": ns}, "spec": map[string]any{"replicas": 1, "selector": map[string]any{"app": name}, "template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": name}}, "spec": podSpec}}}}
}

func TestSecurityAnalyzer_ReplicationControllerPrivilegedTriggersHTSEC001(t *testing.T) {
	r := rcWithPodSpec("rc", "ns", map[string]any{"containers": []any{map[string]any{
		"name": "app", "image": "nginx",
		"securityContext": map[string]any{"privileged": true},
		"resources":       map[string]any{"requests": map[string]any{"cpu": "100m"}, "limits": map[string]any{"cpu": "200m"}},
	}}})
	fnds, checks, err := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	if err != nil {
		t.Fatal(err)
	}
	f := findRule(fnds, "HT-SEC-001")
	if f == nil || f.Resource.Kind != "ReplicationController" || f.Resource.Name != "rc" {
		t.Fatalf("expected HT-SEC-001 for ReplicationController rc, got %+v checks=%+v", fnds, checks)
	}
}

func TestSecurityAnalyzer_ReplicationControllerSecureDoesNotTriggerHTSEC001(t *testing.T) {
	r := rcWithPodSpec("rc", "ns", map[string]any{"containers": []any{map[string]any{
		"name": "app", "image": "nginx",
		"securityContext": map[string]any{"privileged": false},
		"resources":       map[string]any{"requests": map[string]any{"cpu": "100m"}, "limits": map[string]any{"cpu": "200m"}},
	}}})
	fnds, _, _ := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	if hasRule(fnds, "HT-SEC-001") {
		t.Fatalf("unexpected HT-SEC-001: %+v", fnds)
	}
}

func TestSecurityAnalyzer_ReplicationControllerMissingTemplateIsSafe(t *testing.T) {
	r := manifest.Resource{APIVersion: "v1", Kind: "ReplicationController", Namespace: "ns", Name: "rc", Source: manifest.SourceRef{TemplatePath: "templates/rc.yaml"}, Raw: map[string]any{"apiVersion": "v1", "kind": "ReplicationController", "metadata": map[string]any{"name": "rc", "namespace": "ns"}, "spec": map[string]any{"replicas": 1}}}
	fnds, checks, err := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r}}})
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(fnds, "HT-SEC-001") {
		t.Fatalf("missing template must not produce privileged finding: %+v", fnds)
	}
	if len(checks) == 0 || checks[0].Status != findings.CheckCompleted {
		t.Fatalf("unexpected checks: %+v", checks)
	}
}

func TestSecurityAnalyzer_MultipleReplicationControllersAreIndependent(t *testing.T) {
	r1 := rcWithPodSpec("rc-a", "ns", map[string]any{"containers": []any{map[string]any{"name": "app", "image": "nginx", "securityContext": map[string]any{"privileged": true}, "resources": map[string]any{"requests": map[string]any{"cpu": "100m"}, "limits": map[string]any{"cpu": "200m"}}}}})
	r2 := rcWithPodSpec("rc-b", "ns", map[string]any{"containers": []any{map[string]any{"name": "app", "image": "nginx", "securityContext": map[string]any{"privileged": false}, "resources": map[string]any{"requests": map[string]any{"cpu": "100m"}, "limits": map[string]any{"cpu": "200m"}}}}})
	fnds, _, _ := NewCoreSecurityAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{r1, r2}}})
	if !hasRule(fnds, "HT-SEC-001") {
		t.Fatalf("expected at least one HT-SEC-001: %+v", fnds)
	}
	var privilegedNames []string
	for _, f := range fnds {
		if f.RuleID == "HT-SEC-001" {
			privilegedNames = append(privilegedNames, f.Resource.Name)
		}
	}
	if len(privilegedNames) != 1 || privilegedNames[0] != "rc-a" {
		t.Fatalf("expected exactly rc-a privileged, got %v", privilegedNames)
	}
}
