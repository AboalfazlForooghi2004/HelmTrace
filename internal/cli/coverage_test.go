package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

func TestRenderCoverageChecksCountHooksAndCRDs(t *testing.T) {
	inv := &manifest.Inventory{Resources: []manifest.Resource{
		{Kind: "Job", Source: manifest.SourceRef{Hook: true}},
		{Kind: "Job", Source: manifest.SourceRef{Hook: true}},
		{Kind: "CustomResourceDefinition"},
		{Kind: "Deployment"},
	}}
	checks := renderCoverageChecks(inv)
	if len(checks) != 2 {
		t.Fatalf("expected 2 coverage checks, got %+v", checks)
	}
	for _, c := range checks {
		if c.Status != findings.CheckCompleted {
			t.Fatalf("expected completed coverage check, got %+v", c)
		}
	}
	if !strings.Contains(checks[0].Reason, "2 Helm hook resources") {
		t.Fatalf("unexpected hooks coverage reason: %q", checks[0].Reason)
	}
	if !strings.Contains(checks[1].Reason, "1 CRD resource") {
		t.Fatalf("unexpected CRDs coverage reason: %q", checks[1].Reason)
	}
	if !strings.Contains(checks[0].Reason, "never executed") || !strings.Contains(checks[1].Reason, "never installed") {
		t.Fatalf("coverage reasons must state no-execution/no-install guarantees: %+v", checks)
	}

	empty := renderCoverageChecks(&manifest.Inventory{})
	if !strings.Contains(empty[0].Reason, "no Helm hook resources") || !strings.Contains(empty[1].Reason, "no CRD resources") {
		t.Fatalf("unexpected empty coverage reasons: %+v", empty)
	}
}

func TestScanIncludesHooksAndCRDs(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"scan", "../../testdata/charts/subchart-hooks-crds", "--verbose", "--fail-on", "none"}, &out, &errBuf)
	if code != ExitSuccess {
		t.Fatalf("expected exit %d, got %d stdout=%s stderr=%s", ExitSuccess, code, out.String(), errBuf.String())
	}
	output := out.String()
	for _, want := range []string{
		"hooks-coverage: completed",
		"crds-coverage: completed",
		"included 1 Helm hook resource",
		"included 1 CRD resource",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("expected output to contain %q, got %q", want, output)
		}
	}
	for _, unwanted := range []string{"hooks are not rendered", "CRDs are not included"} {
		if strings.Contains(output, unwanted) || strings.Contains(errBuf.String(), unwanted) {
			t.Fatalf("generic coverage warning %q should be removed, stdout=%q stderr=%q", unwanted, output, errBuf.String())
		}
	}
	if !strings.Contains(output, "batch/v1/Job default/helmtrace-release-child-post-install") {
		t.Fatalf("expected subchart hook resource findings in report, got %q", output)
	}
}
