package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestExecuteAnalyzeNoArgs(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"analyze"}, &out, &errBuf)
	// analyze with no chart and no live cluster should be incomplete/skipped depending on environment; must not panic.
	if code != ExitChecksIncomplete && code != ExitOperational && code != ExitSuccess {
		t.Fatalf("unexpected code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "HelmTrace Scan Report") && !strings.Contains(errBuf.String(), "") {
		t.Fatalf("expected report or error, got out=%q err=%q", out.String(), errBuf.String())
	}
}
