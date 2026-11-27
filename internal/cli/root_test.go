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
	outStr := out.String()
	if !strings.Contains(outStr, "HelmTrace doctor") {
		t.Fatalf("expected doctor output, got %q", outStr)
	}
	if !strings.Contains(outStr, "Trivy:") {
		t.Fatalf("expected trivy status in doctor output, got %q", outStr)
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
		"Result: INCOMPLETE",
		"kubernetes-api-live-state: skipped [kubernetes-api]",
		"runtime-observation: skipped [runtime]",
		"trivy: skipped [static]",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("expected output to contain %q, got %q", want, output)
		}
	}
	errOutput := errBuf.String()
	for _, want := range []string{
		"warning: hooks are not rendered in Gate 3; hook resources are not analyzed",
		"warning: CRDs are not included in Gate 3 render; CRD resources may be unverified",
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
