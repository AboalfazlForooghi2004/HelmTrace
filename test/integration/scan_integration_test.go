package integration

import (
	"bytes"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/cli"
)

func TestScanIntegration_Gate2Fixture(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := cli.Execute([]string{"scan", "../../testdata/charts/gate2", "-n", "gate2"}, &out, &errBuf)
	if code != cli.ExitFindings {
		t.Fatalf("expected exit %d got %d stdout=%s stderr=%s", cli.ExitFindings, code, out.String(), errBuf.String())
	}
	stdout := out.String()
	for _, want := range []string{
		"HT-SEC-001", "HT-SEC-004", "HT-SEC-003", "HT-SEC-002", "HT-SEC-009", "HT-SEC-005",
		"HT-SVC-002", "HT-PORT-001",
		"Live Kubernetes checks — live Kubernetes API verification not performed in static scan",
		// Phase 1 reports every runtime skip under its own check identity instead
		// of collapsing them into one generic "Runtime checks" label.
		"Runtime listening ports — runtime listening not verified",
		"Runtime evidence — no runtime evidence source configured",
		"Runtime port analysis — no runtime evidence source configured",
		"Runtime declared-port listeners — declared-port listener comparison not performed",
		"Runtime listener changes — listener change detection not performed",
		// A static scan must not claim that runtime evidence was collected.
		"Runtime evidence: not collected",
		// Every check record must be accounted for by exactly one outcome.
		"Checks: 11 completed · 8 skipped · 0 failed · 0 not applicable (total 19)",
		// Unrequested optional runtime checks must not make the scan incomplete.
		"Result: COMPLETED WITH FINDINGS",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("missing %q in stdout:\n%s", want, stdout)
		}
	}
	for _, unwanted := range []string{
		"Runtime checks — no runtime evidence source configured; listening-socket checks need an exported socket snapshot",
		"Runtime checks — ",
		"Runtime evidence: collected",
		"Result: INCOMPLETE",
	} {
		if strings.Contains(stdout, unwanted) {
			t.Fatalf("unexpected %q in stdout:\n%s", unwanted, stdout)
		}
	}
}
