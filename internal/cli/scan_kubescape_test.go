package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestExecuteScanKubescapeDisabledByDefault(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"scan", "../../testdata/charts/gate2"}, &out, &errBuf)
	if code != ExitSuccess && code != ExitFindings {
		t.Fatalf("expected exit %d or %d, got %d stdout=%s stderr=%s", ExitSuccess, ExitFindings, code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "kubescape-controls: skipped") {
		t.Fatalf("expected Kubescape check to be skipped by default, got %q", out.String())
	}
	if strings.Contains(out.String(), "KS-C-") {
		t.Fatalf("Kubescape findings must not appear when disabled: %q", out.String())
	}
}

func TestExecuteScanKubescapeEnabled(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"scan", "../../testdata/charts/gate2", "--enable-kubescape"}, &out, &errBuf)
	if code != ExitSuccess && code != ExitFindings {
		t.Fatalf("expected exit %d or %d, got %d stdout=%s stderr=%s", ExitSuccess, ExitFindings, code, out.String(), errBuf.String())
	}
	output := out.String()
	for _, want := range []string{"kubescape-controls: completed", "KS-C-0017", "HT-PVC-001"} {
		if !strings.Contains(output, want) {
			t.Fatalf("expected output to contain %q, got %q", want, output)
		}
	}
}
