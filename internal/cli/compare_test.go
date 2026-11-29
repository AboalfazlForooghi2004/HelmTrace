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
