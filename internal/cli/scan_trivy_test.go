package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExecuteScanImageScanDisabledByDefault(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"scan", "../../testdata/charts/gate2"}, &out, &errBuf)
	if code != ExitSuccess && code != ExitFindings {
		t.Fatalf("expected exit %d or %d, got %d stdout=%s stderr=%s", ExitSuccess, ExitFindings, code, out.String(), errBuf.String())
	}
	output := out.String()
	if strings.Contains(output, "trivy-image:") || strings.Contains(output, "trivy-install:") {
		t.Fatalf("Trivy must not run without --image-scan: %q", output)
	}
	if !strings.Contains(output, "Trivy — image scan not requested; use --image-scan") {
		t.Fatalf("expected Trivy skipped summary, got %q", output)
	}
}

func TestExecuteScanImageScanMissingTrivyNonInteractive(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"scan", "../../testdata/charts/gate2", "--image-scan", "--trivy-binary", "/definitely/missing/trivy"}, &out, &errBuf)
	if code != ExitChecksIncomplete {
		t.Fatalf("expected exit %d, got %d stdout=%s stderr=%s", ExitChecksIncomplete, code, out.String(), errBuf.String())
	}
	output := out.String()
	// The summary groups checks that share a label and a reason, but it always
	// names every grouped record. Both trivy and trivy-install failed for the
	// same explicitly requested scan, so they stay traceable in the label.
	for _, want := range []string{
		"Trivy (2 checks: trivy, trivy-install) — Trivy is not installed; interactive installation is unavailable in non-interactive execution.",
		"Result: INCOMPLETE",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("expected output to contain %q, got %q", want, output)
		}
	}
	if strings.Contains(output, "trivy-image:") {
		t.Fatalf("image scan must not run when Trivy is unavailable: %q", output)
	}
}

func TestExecuteScanImageScanNoImagesIsNotApplicable(t *testing.T) {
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
	code := Execute([]string{"scan", dir, "--image-scan", "--trivy-binary", "/definitely/missing/trivy", "--verbose"}, &out, &errBuf)
	if code != ExitSuccess && code != ExitFindings {
		t.Fatalf("expected exit %d or %d, got %d stdout=%s stderr=%s", ExitSuccess, ExitFindings, code, out.String(), errBuf.String())
	}
	output := out.String()
	if !strings.Contains(output, "trivy: not_applicable [static]") {
		t.Fatalf("expected not_applicable image scan, got %q", output)
	}
	if strings.Contains(output, "trivy-install") || strings.Contains(output, "trivy-database") {
		t.Fatalf("no images must not trigger Trivy install/DB preflight: %q", output)
	}
}

func TestExecuteScanRemovedEnableTrivyFlag(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"scan", "../../testdata/charts/gate2", "--enable-trivy"}, &out, &errBuf)
	if code != ExitUsage {
		t.Fatalf("expected exit %d for removed --enable-trivy, got %d stdout=%s stderr=%s", ExitUsage, code, out.String(), errBuf.String())
	}
}
