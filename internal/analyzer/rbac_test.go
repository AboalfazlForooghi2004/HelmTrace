package analyzer

import (
	"context"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

func TestRBACAnalyzer_WildcardRole(t *testing.T) {
	role := rbacResource("Role", "ns", "wild", map[string]any{
		"rules": []any{map[string]any{"apiGroups": []any{"*"}, "resources": []any{"*"}, "verbs": []any{"*"}}},
	})
	fnds, checks, err := NewRBACAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{role}}})
	if err != nil {
		t.Fatal(err)
	}
	f := findRule(fnds, "HT-RBAC-001")
	if f == nil || f.Severity != findings.SeverityHigh {
		t.Fatalf("expected high HT-RBAC-001, got %+v", fnds)
	}
	assertCheckStatus(t, checks, "rbac-analysis", findings.CheckCompleted)
}

func TestRBACAnalyzer_SecretsAccess(t *testing.T) {
	role := rbacResource("ClusterRole", "", "secret-reader", map[string]any{
		"rules": []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"get", "list"}}},
	})
	fnds, _, _ := NewRBACAnalyzer().Analyze(context.Background(), Input{Inventory: &manifest.Inventory{Resources: []manifest.Resource{role}}})
	f := findRule(fnds, "HT-RBAC-002")
	if f == nil || f.Severity != findings.SeverityHigh {
		t.Fatalf("expected high HT-RBAC-002 for ClusterRole, got %+v", fnds)
	}
}

func TestRBACAnalyzer_ExecAndEscalation(t *testing.T) {
	role := rbacResource("Role", "ns", "exec", map[string]any{
		"rules": []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"pods/exec"}, "verbs": []any{"create"}}},
	})
	fnds, _, _ := NewRBACAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{role}}})
	if !hasRule(fnds, "HT-RBAC-003") {
		t.Fatalf("expected HT-RBAC-003, got %+v", fnds)
	}
}

func TestRBACAnalyzer_NodesProxy(t *testing.T) {
	for _, verb := range []string{"get", "create", "*"} {
		role := rbacResource("ClusterRole", "", "kubelet-proxy", map[string]any{
			"rules": []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"nodes/proxy"}, "verbs": []any{verb}}},
		})
		fnds, _, _ := NewRBACAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{role}}})
		f := findRule(fnds, "HT-RBAC-003")
		if f == nil || !strings.Contains(f.Evidence, "resource:nodes/proxy") {
			t.Fatalf("expected HT-RBAC-003 for nodes/proxy verb=%s, got %+v", verb, fnds)
		}
	}
	// Reading node objects alone is not kubelet API access.
	role := rbacResource("ClusterRole", "", "nodes-read", map[string]any{
		"rules": []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"nodes"}, "verbs": []any{"get", "list"}}},
	})
	fnds, _, _ := NewRBACAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{role}}})
	if hasRule(fnds, "HT-RBAC-003") {
		t.Fatalf("get/list on nodes must not be reported as nodes/proxy access: %+v", fnds)
	}
}

func TestRBACAnalyzer_ClusterAdminBinding(t *testing.T) {
	binding := rbacResource("RoleBinding", "ns", "admin-binding", map[string]any{
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "app", "namespace": "ns"}},
	})
	fnds, _, _ := NewRBACAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{binding}}})
	f := findRule(fnds, "HT-RBAC-004")
	if f == nil || f.Severity != findings.SeverityHigh {
		t.Fatalf("expected high HT-RBAC-004, got %+v", fnds)
	}
	if hasRule(fnds, "HT-RBAC-005") {
		t.Fatalf("cluster-admin should not also be reported as missing role: %+v", fnds)
	}
}

func TestRBACAnalyzer_MissingRoleReference(t *testing.T) {
	binding := rbacResource("RoleBinding", "ns", "missing-binding", map[string]any{
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "not-rendered"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "app", "namespace": "ns"}},
	})
	fnds, _, _ := NewRBACAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{binding}}})
	f := findRule(fnds, "HT-RBAC-005")
	if f == nil || f.Severity != findings.SeverityInfo || f.VerificationStatus != findings.StatusInferred {
		t.Fatalf("expected inferred info HT-RBAC-005, got %+v", fnds)
	}
}

func TestRBACAnalyzer_Negative(t *testing.T) {
	role := rbacResource("Role", "ns", "reader", map[string]any{
		"rules": []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"pods"}, "verbs": []any{"get", "list"}}},
	})
	binding := rbacResource("RoleBinding", "ns", "reader-binding", map[string]any{
		"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "reader"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "app", "namespace": "ns"}},
	})
	fnds, _, _ := NewRBACAnalyzer().Analyze(context.Background(), Input{Namespace: "ns", Inventory: &manifest.Inventory{Resources: []manifest.Resource{role, binding}}})
	if len(fnds) != 0 {
		t.Fatalf("expected no findings, got %+v", fnds)
	}
}

func rbacResource(kind, ns, name string, fields map[string]any) manifest.Resource {
	apiVersion := "rbac.authorization.k8s.io/v1"
	raw := map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": map[string]any{"name": name, "namespace": ns}}
	for k, v := range fields {
		raw[k] = v
	}
	return manifest.Resource{APIVersion: apiVersion, Kind: kind, Namespace: ns, Name: name, Source: manifest.SourceRef{TemplatePath: "templates/rbac.yaml"}, Raw: raw}
}
