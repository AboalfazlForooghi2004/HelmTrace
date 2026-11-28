package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestExecuteAnalyzeNoArgsRequiresLiveChecks(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"analyze", "--kubeconfig", "/definitely/missing/kubeconfig"}, &out, &errBuf)
	if code != ExitChecksIncomplete {
		t.Fatalf("expected exit %d, got %d stdout=%s stderr=%s", ExitChecksIncomplete, code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "kubernetes-client: skipped [kubernetes-api]") {
		t.Fatalf("expected kubernetes-client skipped check, got %q", out.String())
	}
}

func TestExecuteAnalyzeWithChartRequiredLiveSkipped(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"analyze", "../../testdata/charts/valid", "--release", "app-a", "-n", "default", "--kubeconfig", "/definitely/missing/kubeconfig"}, &out, &errBuf)
	if code != ExitChecksIncomplete {
		t.Fatalf("expected exit %d, got %d stdout=%s stderr=%s", ExitChecksIncomplete, code, out.String(), errBuf.String())
	}
	output := out.String()
	for _, want := range []string{"helm-render: completed [static]", "kubernetes-client: skipped [kubernetes-api]", "Result: INCOMPLETE"} {
		if !strings.Contains(output, want) {
			t.Fatalf("expected output to contain %q, got %q", want, output)
		}
	}
}
