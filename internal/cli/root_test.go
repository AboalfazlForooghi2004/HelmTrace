package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestExecuteVersion(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"version"}, &out, &errBuf)
	if code != ExitSuccess {
		t.Fatalf("expected exit %d, got %d stderr=%s", ExitSuccess, code, errBuf.String())
	}
	if !strings.Contains(out.String(), "helmtrace") {
		t.Fatalf("expected version output, got %q", out.String())
	}
}

func TestExecuteDoctor(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"doctor"}, &out, &errBuf)
	if code != ExitSuccess {
		t.Fatalf("expected exit %d, got %d stderr=%s", ExitSuccess, code, errBuf.String())
	}
	if !strings.Contains(out.String(), "not checked in Gate 1") {
		t.Fatalf("expected doctor output, got %q", out.String())
	}
}

func TestExecuteScanValidChart(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"scan", "../../testdata/charts/valid", "-n", "test-ns"}, &out, &errBuf)
	if code != ExitChecksIncomplete {
		t.Fatalf("expected exit %d, got %d stdout=%s stderr=%s", ExitChecksIncomplete, code, out.String(), errBuf.String())
	}
	output := out.String()
	for _, want := range []string{
		"HelmTrace Scan Report",
		"Target: ../../testdata/charts/valid (ns=test-ns)",
		"Mode: scan",
		"Verification: static (local render only; live/runtime checks reported separately)",
		"Result: INCOMPLETE",
		"kubernetes-api-live-state: skipped [kubernetes-api]",
		"runtime-observation: skipped [runtime]",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("expected output to contain %q, got %q", want, output)
		}
	}
	errOutput := errBuf.String()
	for _, want := range []string{
		"warning: hooks are not rendered in Gate 2; hook resources are not analyzed",
		"warning: CRDs are not included in Gate 2 render; CRD resources may be unverified",
	} {
		if !strings.Contains(errOutput, want) {
			t.Fatalf("expected stderr to contain %q, got %q", want, errOutput)
		}
	}
}

func TestExecuteUnknownCommand(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"nope"}, &out, &errBuf)
	if code != ExitUsage {
		t.Fatalf("expected exit %d, got %d", ExitUsage, code)
	}
}
