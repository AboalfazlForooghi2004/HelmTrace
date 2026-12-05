package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestExecuteCompareMissingRelease(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"compare", "../../testdata/charts/valid"}, &out, &errBuf)
	if code != ExitUsage {
		t.Fatalf("expected exit %d, got %d stdout=%s stderr=%s", ExitUsage, code, out.String(), errBuf.String())
	}
}

func TestExecuteCompareRequiredLiveSkipped(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"compare", "../../testdata/charts/valid", "--release", "app-a", "-n", "default", "--kubeconfig", "/definitely/missing/kubeconfig"}, &out, &errBuf)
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

func TestExecuteCompareUsesReleaseNameForRendering(t *testing.T) {
	chart := writeReleaseChart(t)
	var out, errBuf bytes.Buffer
	Execute([]string{"compare", chart, "--release", "custom-rel", "-n", "default", "--kubeconfig", "/definitely/missing/kubeconfig"}, &out, &errBuf)
	// The compact finding table wraps long resource names at the terminal width,
	// so assert on the rendered finding identity, which is printed unwrapped.
	if !strings.Contains(out.String(), "HT-SEC-001:apps-v1:Deployment:default:custom-rel-app:app:static") {
		t.Fatalf("rendered release name must be used, got %q", out.String())
	}
	if strings.Contains(out.String(), "default:helmtrace-release-app") {
		t.Fatalf("default release name leaked into rendering: %q", out.String())
	}
}

func TestExecuteScanLiveFalseDoesNotAttemptLiveChecks(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"scan", "../../testdata/charts/valid", "--live=false"}, &out, &errBuf)
	if code == ExitChecksIncomplete {
		t.Fatalf("--live=false must not make live checks required: %d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if strings.Contains(out.String(), "kubernetes client unavailable") {
		t.Fatalf("--live=false attempted live collection: %q", out.String())
	}
	if !strings.Contains(out.String(), "live Kubernetes API verification not performed") {
		t.Fatalf("expected explicit static-scan live skip, got %q", out.String())
	}
}
