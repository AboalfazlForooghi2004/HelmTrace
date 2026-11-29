package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/analyzer"
	"github.com/helmtrace/helmtrace/internal/helm"
)

func TestExecuteScanNativeControlsRunByDefault(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"scan", "../../testdata/charts/gate2", "--verbose"}, &out, &errBuf)
	if code != ExitSuccess && code != ExitFindings {
		t.Fatalf("expected exit %d or %d, got %d stdout=%s stderr=%s", ExitSuccess, ExitFindings, code, out.String(), errBuf.String())
	}
	output := out.String()
	for _, want := range []string{"kubescape-controls: completed [static]", "KS-C-0017"} {
		if !strings.Contains(output, want) {
			t.Fatalf("expected output to contain %q, got %q", want, output)
		}
	}
	for _, forbidden := range []string{"--enable-kubescape", "Kubescape disabled", "opt-in"} {
		if strings.Contains(output, forbidden) {
			t.Fatalf("native controls must not appear optional (%q): %q", forbidden, output)
		}
	}
}

func TestRunStaticAnalyzersAlwaysIncludesNativeControls(t *testing.T) {
	r := helm.NewRenderer()
	_, inv, _, err := r.RenderAndInventory(helm.RenderOptions{ChartPath: "../../testdata/charts/gate2", Namespace: "default"})
	if err != nil {
		t.Fatal(err)
	}
	_, checks := runStaticAnalyzers(context.Background(), analyzer.Input{Namespace: "default", Inventory: inv, RenderedInventory: inv})
	found := false
	for _, c := range checks {
		if c.Name != "kubescape-controls" {
			continue
		}
		found = true
		if c.Status != "completed" {
			t.Fatalf("expected native controls completed, got %s (%s)", c.Status, c.Reason)
		}
		if strings.Contains(strings.ToLower(c.Reason), "disabled") {
			t.Fatalf("native controls must never be reported as disabled: %s", c.Reason)
		}
	}
	if !found {
		t.Fatalf("native controls check not present in %+v", checks)
	}
}

func TestRemovedEnableKubescapeFlagAcrossCommands(t *testing.T) {
	cases := [][]string{
		{"scan", "../../testdata/charts/gate2", "--enable-kubescape"},
		{"analyze", "../../testdata/charts/gate2", "--enable-kubescape"},
		{"compare", "../../testdata/charts/gate2", "--release", "app-a", "--enable-kubescape"},
	}
	for _, args := range cases {
		var out, errBuf bytes.Buffer
		code := Execute(args, &out, &errBuf)
		if code != ExitUsage {
			t.Fatalf("%v: expected exit %d for removed flag, got %d stdout=%s stderr=%s", args, ExitUsage, code, out.String(), errBuf.String())
		}
	}
}

func TestExecuteAnalyzeNativeControlsRunWithoutFlag(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"analyze", "../../testdata/charts/gate2", "--release", "app-a", "-n", "default", "--kubeconfig", "/definitely/missing/kubeconfig", "--verbose"}, &out, &errBuf)
	if code != ExitChecksIncomplete {
		t.Fatalf("expected exit %d, got %d stdout=%s stderr=%s", ExitChecksIncomplete, code, out.String(), errBuf.String())
	}
	output := out.String()
	for _, want := range []string{"kubescape-controls: completed [static]", "KS-C-0017"} {
		if !strings.Contains(output, want) {
			t.Fatalf("expected analyze output to contain %q, got %q", want, output)
		}
	}
	for _, forbidden := range []string{"--enable-kubescape", "Kubescape disabled"} {
		if strings.Contains(output, forbidden) {
			t.Fatalf("native controls must not appear optional in analyze (%q): %q", forbidden, output)
		}
	}
}

func TestExecuteCompareNativeControlsRunWithoutFlag(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"compare", "../../testdata/charts/gate2", "--release", "app-a", "-n", "default", "--kubeconfig", "/definitely/missing/kubeconfig", "--verbose"}, &out, &errBuf)
	if code != ExitChecksIncomplete {
		t.Fatalf("expected exit %d, got %d stdout=%s stderr=%s", ExitChecksIncomplete, code, out.String(), errBuf.String())
	}
	output := out.String()
	for _, want := range []string{"kubescape-controls: completed [static]", "KS-C-0017"} {
		if !strings.Contains(output, want) {
			t.Fatalf("expected compare output to contain %q, got %q", want, output)
		}
	}
	for _, forbidden := range []string{"--enable-kubescape", "Kubescape disabled"} {
		if strings.Contains(output, forbidden) {
			t.Fatalf("native controls must not appear optional in compare (%q): %q", forbidden, output)
		}
	}
}
