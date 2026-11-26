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
		t.Fatalf("expected gate 1 doctor output, got %q", out.String())
	}
}

func TestExecuteScanScaffold(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"scan", "./chart"}, &out, &errBuf)
	if code != ExitUsage {
		t.Fatalf("expected exit %d, got %d", ExitUsage, code)
	}
	if !strings.Contains(errBuf.String(), "Gate 1") {
		t.Fatalf("expected gate 1 message, got %q", errBuf.String())
	}
}

func TestExecuteUnknownCommand(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"nope"}, &out, &errBuf)
	if code != ExitUsage {
		t.Fatalf("expected exit %d, got %d", ExitUsage, code)
	}
}
