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
	if code != ExitSuccess && code != ExitFindings {
		t.Fatalf("expected exit %d or %d, got %d stdout=%s stderr=%s", ExitSuccess, ExitFindings, code, out.String(), errBuf.String())
	}
	output := out.String()
	for _, want := range []string{
		"HelmTrace Scan Report",
		"Target: ../../testdata/charts/valid (ns=test-ns)",
		"Mode: scan",
		"Result: COMPLETED WITH FINDINGS",
		"KS-C-0034",
		"Live Kubernetes checks — ",
		"Runtime evidence — ",
		"Trivy — image scan not requested; use --image-scan",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("expected output to contain %q, got %q", want, output)
		}
	}
	errOutput := errBuf.String()
	for _, unwanted := range []string{
		"hooks are not rendered",
		"CRDs are not included",
	} {
		if strings.Contains(errOutput, unwanted) {
			t.Fatalf("generic coverage warning %q should be removed, got %q", unwanted, errOutput)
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

func TestExecuteScanInvalidFailOn(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"scan", "../../testdata/charts/valid", "--fail-on", "bogus"}, &out, &errBuf)
	if code != ExitUsage {
		t.Fatalf("expected exit %d, got %d stdout=%s stderr=%s", ExitUsage, code, out.String(), errBuf.String())
	}
}

func TestExecuteScanFailOnNone(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"scan", "../../testdata/charts/gate2", "--fail-on", "none"}, &out, &errBuf)
	if code != ExitSuccess {
		t.Fatalf("expected exit %d with fail-on none, got %d stdout=%s stderr=%s", ExitSuccess, code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "Result: COMPLETED WITH FINDINGS") {
		t.Fatalf("expected findings report, got %q", out.String())
	}
}

func TestExecuteFlagParseErrorPrintedOnce(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"scan", "--definitely-unknown-flag"}, &out, &errBuf)
	if code != ExitUsage {
		t.Fatalf("expected exit %d, got %d", ExitUsage, code)
	}
	if got := strings.Count(errBuf.String(), "unknown flag"); got != 1 {
		t.Fatalf("flag error must be printed once, got %d: %q", got, errBuf.String())
	}
}
