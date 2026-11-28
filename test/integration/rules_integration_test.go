package integration

import (
	"bytes"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/cli"
)

func TestScanIntegration_SecuritySuite(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := cli.Execute([]string{"scan", "../../testdata/charts/security-suite", "-n", "security"}, &out, &errBuf)
	if code != cli.ExitFindings {
		t.Fatalf("expected exit %d got %d stdout=%s stderr=%s", cli.ExitFindings, code, out.String(), errBuf.String())
	}
	stdout := out.String()
	for _, want := range []string{
		"HT-SEC-001", "HT-SEC-003", "HT-SEC-004", "HT-SEC-005", "HT-SEC-008", "HT-SEC-009",
		"HT-SEC-010", "HT-SEC-011", "HT-IMG-001", "HT-SVC-006", "HT-RBAC-001", "HT-RBAC-004",
		"Findings by category", "SEVERITY", "CATEGORY", "Related:", "Runtime evidence: not collected", "COMPLETED WITH FINDINGS",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("missing %q in stdout:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "fixture-not-a-real-secret") {
		t.Fatalf("embedded credential value leaked in report:\n%s", stdout)
	}
}

func TestScanIntegration_SecuritySuiteFailOnNone(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := cli.Execute([]string{"scan", "../../testdata/charts/security-suite", "--fail-on", "none"}, &out, &errBuf)
	if code != cli.ExitSuccess {
		t.Fatalf("expected exit %d got %d stdout=%s stderr=%s", cli.ExitSuccess, code, out.String(), errBuf.String())
	}
}

func TestScanIntegration_MalformedChart(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := cli.Execute([]string{"scan", "../../testdata/charts/malformed"}, &out, &errBuf)
	if code != cli.ExitOperational {
		t.Fatalf("expected exit %d got %d stdout=%s stderr=%s", cli.ExitOperational, code, out.String(), errBuf.String())
	}
}

func TestScanIntegration_RenderingFailure(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := cli.Execute([]string{"scan", "../../testdata/charts/rendering-failure"}, &out, &errBuf)
	if code != cli.ExitOperational {
		t.Fatalf("expected exit %d got %d stdout=%s stderr=%s", cli.ExitOperational, code, out.String(), errBuf.String())
	}
}

func TestDoctorReportsVersions(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := cli.Execute([]string{"doctor"}, &out, &errBuf)
	if code != cli.ExitSuccess {
		t.Fatalf("expected exit %d got %d stderr=%s", cli.ExitSuccess, code, errBuf.String())
	}
	stdout := out.String()
	for _, want := range []string{"Go: go", "Helm:", "Kube context:"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("missing %q in doctor output:\n%s", want, stdout)
		}
	}
}
