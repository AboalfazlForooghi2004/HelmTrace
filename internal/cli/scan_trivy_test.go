package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExecuteScanTrivyEnabledMissingBinary(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"scan", "../../testdata/charts/gate2", "--enable-trivy", "--trivy-binary", "/definitely/missing/trivy"}, &out, &errBuf)
	if code != ExitChecksIncomplete {
		t.Fatalf("expected exit %d, got %d stdout=%s stderr=%s", ExitChecksIncomplete, code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "trivy-image:") {
		t.Fatalf("expected trivy image check in output, got %q", out.String())
	}
}

func TestExecuteScanTrivyEnabledNoImages(t *testing.T) {
	// chart with no container images? use a chart that has no pods; create temp chart
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte("apiVersion: v2\nname: empty\nversion: 0.1.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "templates"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "templates", "cm.yaml"), []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\ndata:\n  k: v\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := Execute([]string{"scan", dir, "--enable-trivy", "--trivy-binary", "/definitely/missing/trivy"}, &out, &errBuf)
	// No images => trivy check is not_applicable; missing binary irrelevant. Should be success/findings depending on static checks.
	if code != ExitSuccess && code != ExitFindings {
		t.Fatalf("expected exit %d or %d, got %d stdout=%s stderr=%s", ExitSuccess, ExitFindings, code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "trivy: not_applicable") {
		t.Fatalf("expected trivy not_applicable, got %q", out.String())
	}
}
