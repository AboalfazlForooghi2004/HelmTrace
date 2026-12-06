package manifest

import (
	"strings"
	"testing"
)

func TestParseYAMLDocuments_MultiDocAndSource(t *testing.T) {
	yaml := `# Source: chart/templates/a.yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: a
---
# Source: chart/templates/b.yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: b
`
	resources, warnings, err := ParseYAMLDocuments(strings.NewReader(yaml), ParseOptions{ChartPath: "./chart", DefaultNamespace: "default"})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if len(resources) != 2 {
		t.Fatalf("expected 2 resources, got %d", len(resources))
	}
	if resources[0].Source.TemplatePath != "chart/templates/a.yaml" {
		t.Fatalf("unexpected source: %+v", resources[0].Source)
	}
}

func TestParseYAMLDocuments_SkipsEmptyAndMissingName(t *testing.T) {
	yaml := `---
apiVersion: v1
kind: ConfigMap
metadata:
  labels:
    app: x
`
	resources, warnings, err := ParseYAMLDocuments(strings.NewReader(yaml), ParseOptions{DefaultNamespace: "default", TemplatePath: "templates/cm.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	if len(resources) != 0 {
		t.Fatalf("expected no resources, got %+v", resources)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "missing metadata.name") {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
}

func TestParseYAMLDocuments_ClusterScoped(t *testing.T) {
	yaml := `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cr
`
	resources, _, err := ParseYAMLDocuments(strings.NewReader(yaml), ParseOptions{DefaultNamespace: "default"})
	if err != nil {
		t.Fatal(err)
	}
	if len(resources) != 1 || resources[0].Namespace != "" {
		t.Fatalf("expected cluster scoped namespace empty, got %+v", resources)
	}
}
