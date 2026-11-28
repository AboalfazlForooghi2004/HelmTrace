package integration

import (
	"bytes"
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
	if code := cli.Execute([]string{"scan", "../../testdata/charts/valid"}, &out, &err); code != cli.ExitSuccess {
		t.Fatalf("expected success for static-only scan, got %d stdout=%s stderr=%s", code, out.String(), err.String())
	}
}
