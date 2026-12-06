package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExecuteAnalyzeNoArgsRequiresLiveChecks(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"analyze", "--kubeconfig", "/definitely/missing/kubeconfig"}, &out, &errBuf)
	if code != ExitChecksIncomplete {
		t.Fatalf("expected exit %d, got %d stdout=%s stderr=%s", ExitChecksIncomplete, code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "Live Kubernetes checks — kubernetes client unavailable; live checks not verified") {
		t.Fatalf("expected live Kubernetes skipped check, got %q", out.String())
	}
}

func TestExecuteAnalyzeWithChartRequiredLiveSkipped(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"analyze", "../../testdata/charts/valid", "--release", "app-a", "-n", "default", "--kubeconfig", "/definitely/missing/kubeconfig"}, &out, &errBuf)
	if code != ExitChecksIncomplete {
		t.Fatalf("expected exit %d, got %d stdout=%s stderr=%s", ExitChecksIncomplete, code, out.String(), errBuf.String())
	}
	output := out.String()
	for _, want := range []string{"Checks: ", "Live Kubernetes checks — kubernetes client unavailable; live checks not verified", "Result: INCOMPLETE"} {
		if !strings.Contains(output, want) {
			t.Fatalf("expected output to contain %q, got %q", want, output)
		}
	}
}

func writeReleaseChart(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "templates"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte("apiVersion: v2\nname: release-chart\nversion: 0.1.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "templates", "deployment.yaml"), []byte(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Release.Name }}-app
spec:
  selector:
    matchLabels:
      app: test
  template:
    metadata:
      labels:
        app: test
    spec:
      containers:
        - name: app
          image: nginx:1.25
          securityContext:
            privileged: true
`), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestExecuteAnalyzeUsesReleaseNameForRendering(t *testing.T) {
	chart := writeReleaseChart(t)
	var out, errBuf bytes.Buffer
	Execute([]string{"analyze", chart, "--release", "custom-rel", "-n", "default", "--kubeconfig", "/definitely/missing/kubeconfig"}, &out, &errBuf)
	// The compact finding table wraps long resource names at the terminal width,
	// so assert on the rendered finding identity, which is printed unwrapped.
	if !strings.Contains(out.String(), "HT-SEC-001:apps-v1:Deployment:default:custom-rel-app:app:static") {
		t.Fatalf("rendered release name must be used, got %q", out.String())
	}
	if strings.Contains(out.String(), "default:helmtrace-release-app") {
		t.Fatalf("default release name leaked into rendering: %q", out.String())
	}
}
