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
		"Runtime checks — no runtime evidence source configured; listening-socket checks need an exported socket snapshot",
		"COMPLETED WITH FINDINGS",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("missing %q in stdout:\n%s", want, stdout)
		}
	}
}
