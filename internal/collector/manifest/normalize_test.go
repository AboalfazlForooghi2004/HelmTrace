package manifest

import (
	"strings"
	"testing"
)

func TestParseYAMLDocumentsMultiAndEmpty(t *testing.T) {
	docs := `---
apiVersion: v1
kind: ConfigMap
metadata:
  name: cm1
---
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: dep1
  namespace: apps
`
	resources, warnings, err := ParseYAMLDocuments(strings.NewReader(docs), ParseOptions{DefaultNamespace: "default", ChartPath: "/chart"})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if len(resources) != 2 {
		t.Fatalf("expected 2 resources, got %d", len(resources))
	}
	if resources[0].Namespace != "default" {
		t.Fatalf("expected default namespace, got %q", resources[0].Namespace)
	}
	if resources[1].Namespace != "apps" {
		t.Fatalf("expected explicit namespace, got %q", resources[1].Namespace)
	}
}

func TestParseYAMLDocumentsSkipsNonResource(t *testing.T) {
	docs := `foo: bar
---
apiVersion: v1
kind: Service
metadata:
  name: svc
`
	resources, warnings, err := ParseYAMLDocuments(strings.NewReader(docs), ParseOptions{DefaultNamespace: "default"})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(resources) != 1 || resources[0].Kind != "Service" {
		t.Fatalf("unexpected resources: %+v", resources)
	}
	if len(warnings) != 1 {
		t.Fatalf("expected 1 warning, got %v", warnings)
	}
}

func TestParseYAMLDocumentsMalformed(t *testing.T) {
	docs := "apiVersion: v1\nkind: ConfigMap\nmetadata: [\n"
	_, _, err := ParseYAMLDocuments(strings.NewReader(docs), ParseOptions{DefaultNamespace: "default"})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestBuildInventoryIdentityAndMetadata(t *testing.T) {
	inv, warnings, err := BuildInventory("/chart", "ns", []RenderedFile{{TemplatePath: "manifest", Content: `apiVersion: v1
kind: ConfigMap
metadata:
  name: cm
  labels:
    app: demo
  annotations:
    team: platform
`}})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings: %v", warnings)
	}
	if len(inv.Resources) != 1 {
		t.Fatalf("expected 1 resource")
	}
	r := inv.Resources[0]
	if r.Identity() != "v1/ConfigMap/ns/cm" {
		t.Fatalf("unexpected identity: %s", r.Identity())
	}
	if r.Labels["app"] != "demo" || r.Annotations["team"] != "platform" {
		t.Fatalf("metadata missing: %+v", r)
	}
}

func TestParseYAMLDocumentsSourceCommentOverridesGenericManifest(t *testing.T) {
	docs := `# Source: mychart/templates/cm.yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: cm
`
	resources, warnings, err := ParseYAMLDocuments(strings.NewReader(docs), ParseOptions{DefaultNamespace: "default", TemplatePath: "manifest"})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings: %v", warnings)
	}
	if resources[0].Source.TemplatePath != "mychart/templates/cm.yaml" {
		t.Fatalf("expected source comment path, got %q", resources[0].Source.TemplatePath)
	}
}

func TestParseYAMLDocumentsClusterScopedNamespace(t *testing.T) {
	docs := `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cr
`
	resources, warnings, err := ParseYAMLDocuments(strings.NewReader(docs), ParseOptions{DefaultNamespace: "default"})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings: %v", warnings)
	}
	if resources[0].Namespace != "" {
		t.Fatalf("cluster-scoped resource should not have namespace, got %q", resources[0].Namespace)
	}
}

func TestParseYAMLDocumentsMissingNameWarns(t *testing.T) {
	docs := `apiVersion: v1
kind: ConfigMap
metadata:
  labels:
    app: demo
`
	resources, warnings, err := ParseYAMLDocuments(strings.NewReader(docs), ParseOptions{DefaultNamespace: "default", TemplatePath: "manifest"})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(resources) != 0 {
		t.Fatalf("expected no resources, got %+v", resources)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "missing metadata.name") {
		t.Fatalf("expected missing name warning, got %v", warnings)
	}
}

func TestParseYAMLDocumentsSeparatorWithDashContent(t *testing.T) {
	docs := `apiVersion: v1
kind: ConfigMap
metadata:
  name: cm
data:
  note: "--- keep me"
`
	resources, warnings, err := ParseYAMLDocuments(strings.NewReader(docs), ParseOptions{DefaultNamespace: "default"})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings: %v", warnings)
	}
	if len(resources) != 1 {
		t.Fatalf("expected 1 resource, got %d", len(resources))
	}
}
