package helm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeChart(t *testing.T, dir string, files map[string]string) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), dir)
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestRenderValidChart(t *testing.T) {
	chart := writeChart(t, "mychart", map[string]string{
		"Chart.yaml": `apiVersion: v2
name: mychart
version: 0.1.0
`,
		"templates/deploy.yaml": `apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Release.Name }}-app
spec:
  replicas: 1
  selector:
    matchLabels:
      app: demo
  template:
    metadata:
      labels:
        app: demo
    spec:
      containers:
        - name: app
          image: nginx:1.25
`,
	})
	r := NewRenderer()
	res, err := r.Render(RenderOptions{ChartPath: chart, Namespace: "testns", ReleaseName: "rel"})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if res.Namespace != "testns" || res.ReleaseName != "rel" {
		t.Fatalf("unexpected metadata: %+v", res)
	}
	if len(res.Files) == 0 || !strings.Contains(res.Files[0].Content, "kind: Deployment") {
		t.Fatalf("expected deployment manifest: %+v", res.Files)
	}
}

func TestRenderWithValuesOverride(t *testing.T) {
	chart := writeChart(t, "mychart", map[string]string{
		"Chart.yaml":  "apiVersion: v2\nname: mychart\nversion: 0.1.0\n",
		"values.yaml": "replicas: 1\n",
		"templates/deploy.yaml": `apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
spec:
  replicas: {{ .Values.replicas }}
  selector:
    matchLabels: {app: demo}
  template:
    metadata:
      labels: {app: demo}
    spec:
      containers: [{name: app, image: nginx:1.25}]
`,
	})
	valuesFile := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(valuesFile, []byte("replicas: 3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := NewRenderer()
	res, err := r.Render(RenderOptions{ChartPath: chart, ValuesFiles: []string{valuesFile}})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if !strings.Contains(res.Files[0].Content, "replicas: 3") {
		t.Fatalf("expected overridden replicas, got: %s", res.Files[0].Content)
	}
}

func TestRenderInvalidChartPath(t *testing.T) {
	r := NewRenderer()
	_, err := r.Render(RenderOptions{ChartPath: filepath.Join(t.TempDir(), "missing")})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestRenderMissingValuesFile(t *testing.T) {
	chart := writeChart(t, "mychart", map[string]string{
		"Chart.yaml":            "apiVersion: v2\nname: mychart\nversion: 0.1.0\n",
		"templates/config.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n",
	})
	r := NewRenderer()
	_, err := r.Render(RenderOptions{ChartPath: chart, ValuesFiles: []string{filepath.Join(t.TempDir(), "missing.yaml")}})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestRenderInvalidValuesFile(t *testing.T) {
	chart := writeChart(t, "mychart", map[string]string{
		"Chart.yaml":            "apiVersion: v2\nname: mychart\nversion: 0.1.0\n",
		"templates/config.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\ndata:\n  a: {{ .Values.a }}\n",
	})
	valuesFile := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(valuesFile, []byte(": bad\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := NewRenderer()
	_, err := r.Render(RenderOptions{ChartPath: chart, ValuesFiles: []string{valuesFile}})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestRenderTemplateError(t *testing.T) {
	chart := writeChart(t, "mychart", map[string]string{
		"Chart.yaml":            "apiVersion: v2\nname: mychart\nversion: 0.1.0\n",
		"templates/bad.yaml":    "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Values.missing | required \"missing\" }}\n",
	})
	r := NewRenderer()
	_, err := r.Render(RenderOptions{ChartPath: chart})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestRenderErrorRedactsSensitiveValues(t *testing.T) {
	chart := writeChart(t, "mychart", map[string]string{
		"Chart.yaml": "apiVersion: v2\nname: mychart\nversion: 0.1.0\n",
		"templates/bad.yaml": `apiVersion: v1
kind: ConfigMap
metadata:
  name: bad
data:
  v: {{ fail .Values.password }}
`,
	})
	valuesFile := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(valuesFile, []byte("password: supersecret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := NewRenderer()
	_, err := r.Render(RenderOptions{ChartPath: chart, ValuesFiles: []string{valuesFile}})
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "supersecret") {
		t.Fatalf("error leaked sensitive value: %v", err)
	}
	if !strings.Contains(err.Error(), "[redacted") {
		t.Fatalf("expected redacted error, got: %v", err)
	}
}
