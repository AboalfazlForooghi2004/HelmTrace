package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/helm"
)

func TestExecuteScanMissingChart(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"scan", "../../testdata/charts/does-not-exist"}, &out, &errBuf)
	if code != ExitOperational {
		t.Fatalf("expected exit %d, got %d stdout=%s stderr=%s", ExitOperational, code, out.String(), errBuf.String())
	}
}

func TestExecuteScanValuesOverride(t *testing.T) {
	overrideFile := filepath.Join(t.TempDir(), "override.yaml")
	if err := os.WriteFile(overrideFile, []byte("replicaCount: 3\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := Execute([]string{"scan", "../../testdata/charts/values-override", "-f", overrideFile}, &out, &errBuf)
	if code != ExitSuccess && code != ExitFindings {
		t.Fatalf("expected exit %d or %d, got %d stdout=%s stderr=%s", ExitSuccess, ExitFindings, code, out.String(), errBuf.String())
	}
	output := out.String()
	for _, want := range []string{
		"HelmTrace Scan Report",
		"Target: ../../testdata/charts/values-override (ns=default)",
		"Checks: ",
		"Trivy — image scan not requested; use --image-scan",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("expected output to contain %q, got %q", want, output)
		}
	}
	if errBuf.Len() != 0 && strings.Contains(strings.ToLower(errBuf.String()), "error") {
		t.Fatalf("unexpected error output: %s", errBuf.String())
	}

	// Verify the override file actually changes rendered output for the same chart.
	r := helm.NewRenderer()
	base, err := r.Render(helm.RenderOptions{ChartPath: "../../testdata/charts/values-override"})
	if err != nil {
		t.Fatalf("base render: %v", err)
	}
	overridden, err := r.Render(helm.RenderOptions{ChartPath: "../../testdata/charts/values-override", ValuesFiles: []string{overrideFile}})
	if err != nil {
		t.Fatalf("override render: %v", err)
	}
	if containsRendered(base.Files, "replicas: 3") {
		t.Fatalf("base render unexpectedly contained override value")
	}
	if !containsRendered(overridden.Files, "replicas: 3") {
		t.Fatalf("override render did not contain replicas: 3")
	}
}

func TestExecuteScanReportsEffectiveConfigWithoutSetValues(t *testing.T) {
	overrideFile := filepath.Join(t.TempDir(), "prod.yaml")
	if err := os.WriteFile(overrideFile, []byte("replicaCount: 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := Execute([]string{"scan", "../../testdata/charts/values-override", "-f", overrideFile, "--set", "replicaCount=2", "--set", "password=hunter2"}, &out, &errBuf)
	if code != ExitSuccess && code != ExitFindings {
		t.Fatalf("expected exit %d or %d, got %d stdout=%s stderr=%s", ExitSuccess, ExitFindings, code, out.String(), errBuf.String())
	}
	output := out.String()
	for _, want := range []string{"Chart version:", "Values files: " + overrideFile, "Set overrides: 2 (values not printed)"} {
		if !strings.Contains(output, want) {
			t.Fatalf("expected output to contain %q, got %q", want, output)
		}
	}
	if strings.Contains(output, "hunter2") {
		t.Fatalf("--set value leaked into report: %s", output)
	}
}

func containsRendered(files []helm.RenderedFile, needle string) bool {
	for _, f := range files {
		if strings.Contains(f.Content, needle) {
			return true
		}
	}
	return false
}
