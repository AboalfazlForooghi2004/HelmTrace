package analyzer

import (
	"context"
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

func deployWithSC(name, ns string, sc map[string]any) manifest.Resource {
	return deployWithPodSpec(name, ns, map[string]any{"containers": []any{map[string]any{"name": "app", "image": "nginx", "securityContext": sc}}})
}
func deployWithPodSpec(name, ns string, podSpec map[string]any) manifest.Resource {
	return manifest.Resource{APIVersion: "apps/v1", Kind: "Deployment", Namespace: ns, Name: name, Source: manifest.SourceRef{TemplatePath: "templates/deploy.yaml"}, Raw: map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": name, "namespace": ns}, "spec": map[string]any{"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": name}}, "spec": podSpec}}}}
}
