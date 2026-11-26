package analyzer

import (
	"context"
	"testing"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

func TestPortAnalyzer_NumericMismatch(t *testing.T) {
	inv := &manifest.Inventory{Resources: []manifest.Resource{
		svcWithPorts("svc-a", "ns", map[string]string{"app": "a"}, []any{map[string]any{"port": 80, "targetPort": 8081, "protocol": "TCP"}}),
		deployWithPorts("dep-a", "ns", map[string]string{"app": "a"}, []any{map[string]any{"containerPort": 8080, "protocol": "TCP"}}),
	}}
	fnds, checks, err := NewPortConsistencyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(fnds, "HT-PORT-001") {
		t.Fatalf("expected HT-PORT-001, got %+v", fnds)
	}
	assertCheckStatus(t, checks, "port-runtime-listening", findings.CheckSkipped)
}

func TestPortAnalyzer_NamedPortResolved(t *testing.T) {
	inv := &manifest.Inventory{Resources: []manifest.Resource{
		svcWithPorts("svc-a", "ns", map[string]string{"app": "a"}, []any{map[string]any{"port": 80, "targetPort": "http", "protocol": "TCP"}}),
		deployWithPorts("dep-a", "ns", map[string]string{"app": "a"}, []any{map[string]any{"name": "http", "containerPort": 8080, "protocol": "TCP"}}),
	}}
	fnds, _, _ := NewPortConsistencyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if hasRule(fnds, "HT-PORT-002") || hasRule(fnds, "HT-PORT-001") {
		t.Fatalf("did not expect mismatch: %+v", fnds)
	}
}

func TestPortAnalyzer_NamedPortUnresolved(t *testing.T) {
	inv := &manifest.Inventory{Resources: []manifest.Resource{
		svcWithPorts("svc-a", "ns", map[string]string{"app": "a"}, []any{map[string]any{"port": 80, "targetPort": "http", "protocol": "TCP"}}),
		deployWithPorts("dep-a", "ns", map[string]string{"app": "a"}, []any{map[string]any{"name": "admin", "containerPort": 8080, "protocol": "TCP"}}),
	}}
	fnds, _, _ := NewPortConsistencyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if !hasRule(fnds, "HT-PORT-002") {
		t.Fatalf("expected HT-PORT-002, got %+v", fnds)
	}
}

func TestPortAnalyzer_DefaultTargetPort(t *testing.T) {
	inv := &manifest.Inventory{Resources: []manifest.Resource{
		svcWithPorts("svc-a", "ns", map[string]string{"app": "a"}, []any{map[string]any{"port": 8080, "protocol": "TCP"}}),
		deployWithPorts("dep-a", "ns", map[string]string{"app": "a"}, []any{map[string]any{"containerPort": 8080, "protocol": "TCP"}}),
	}}
	fnds, _, _ := NewPortConsistencyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if len(fnds) != 0 {
		t.Fatalf("expected no findings, got %+v", fnds)
	}
}

func TestPortAnalyzer_Ambiguous(t *testing.T) {
	inv := &manifest.Inventory{Resources: []manifest.Resource{
		svcWithPorts("svc-a", "ns", map[string]string{"app": "a"}, []any{map[string]any{"port": 80, "targetPort": 8080, "protocol": "TCP"}}),
		deployWithPorts("dep-a", "ns", map[string]string{"app": "a"}, []any{map[string]any{"containerPort": 8080, "protocol": "TCP"}}),
		deployWithPorts("dep-b", "ns", map[string]string{"app": "a"}, []any{map[string]any{"containerPort": 8080, "protocol": "TCP"}}),
	}}
	fnds, _, _ := NewPortConsistencyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if !hasRule(fnds, "HT-PORT-003") {
		t.Fatalf("expected HT-PORT-003, got %+v", fnds)
	}
}

func TestPortAnalyzer_NoMatchedWorkloads_NoPortFinding(t *testing.T) {
	inv := &manifest.Inventory{Resources: []manifest.Resource{
		svcWithPorts("svc-a", "ns", map[string]string{"app": "missing"}, []any{map[string]any{"port": 80, "targetPort": 9999, "protocol": "TCP"}}),
		deployWithPorts("dep-a", "ns", map[string]string{"app": "a"}, []any{map[string]any{"containerPort": 8080, "protocol": "TCP"}}),
	}}
	fnds, checks, err := NewPortConsistencyAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: inv})
	if err != nil {
		t.Fatal(err)
	}
	if len(fnds) != 0 {
		t.Fatalf("expected no port findings when selector matches no workloads, got %+v", fnds)
	}
	assertCheckStatus(t, checks, "port-consistency", findings.CheckCompleted)
	assertCheckStatus(t, checks, "port-runtime-listening", findings.CheckSkipped)
}

func svcWithPorts(name, ns string, selector map[string]string, ports []any) manifest.Resource {
	sel := map[string]any{}
	for k, v := range selector {
		sel[k] = v
	}
	return manifest.Resource{APIVersion: "v1", Kind: "Service", Namespace: ns, Name: name, Source: manifest.SourceRef{TemplatePath: "templates/svc.yaml"}, Raw: map[string]any{"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"name": name, "namespace": ns}, "spec": map[string]any{"selector": sel, "ports": ports}}}
}

func deployWithPorts(name, ns string, labels map[string]string, ports []any) manifest.Resource {
	lbl := map[string]any{}
	for k, v := range labels {
		lbl[k] = v
	}
	return manifest.Resource{APIVersion: "apps/v1", Kind: "Deployment", Namespace: ns, Name: name, Source: manifest.SourceRef{TemplatePath: "templates/deploy.yaml"}, Raw: map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": name, "namespace": ns}, "spec": map[string]any{"selector": map[string]any{"matchLabels": lbl}, "template": map[string]any{"metadata": map[string]any{"labels": lbl}, "spec": map[string]any{"containers": []any{map[string]any{"name": "app", "image": "nginx", "ports": ports}}}}}}}
}
