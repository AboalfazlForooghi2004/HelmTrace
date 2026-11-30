package integration

import (
	"bytes"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/cli"
)

func TestCLIExitCodes(t *testing.T) {
	var out, err bytes.Buffer
	if code := cli.Execute([]string{"scan"}, &out, &err); code != cli.ExitUsage {
		t.Fatalf("expected usage exit, got %d", code)
	}
	out.Reset()
	err.Reset()
	// A static-only scan must never require cluster connectivity. The fixture
	// currently produces native control findings, so either a clean exit or a
	// findings exit is valid; an incomplete/operational exit is not.
	if code := cli.Execute([]string{"scan", "../../testdata/charts/valid"}, &out, &err); code != cli.ExitSuccess && code != cli.ExitFindings {
		t.Fatalf("expected success or findings for static-only scan, got %d stdout=%s stderr=%s", code, out.String(), err.String())
	}
	if strings.Contains(out.String(), "Result: INCOMPLETE") {
		t.Fatalf("static-only scan must not be incomplete: %s", out.String())
	}
}
