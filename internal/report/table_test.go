package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/helmtrace/helmtrace/internal/findings"
)

func TestWriteFindingsTableColumnsAndValues(t *testing.T) {
	in := []findings.Finding{
		{
			RuleID: "HT-SEC-001", Title: "Container is privileged",
			Severity: findings.SeverityCritical, Category: findings.CategorySecurity,
			Resource: findings.ResourceRef{Kind: "Deployment", Namespace: "prod", Name: "web"},
		},
		{
			RuleID: "HT-PVC-001", Title: "No chart-defined PersistentVolumeClaim found",
			Severity: findings.SeverityInfo, Category: findings.CategoryStorage,
			Resource: findings.ResourceRef{Kind: "HelmChart", Name: "app"},
		},
	}
	var buf bytes.Buffer
	if !writeFindingsTable(&buf, in, 100, false) {
		t.Fatal("expected the table to fit at width 100")
	}
	out := buf.String()
	for _, want := range []string{
		"SEVERITY", "ID", "CATEGORY", "RESOURCE", "TITLE",
		"CRITICAL", "HT-SEC-001", "SECURITY", "Deployment/web", "Container is privileged",
		"INFO", "HT-PVC-001", "STORAGE", "HelmChart/app",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in table output:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Deployment/prod/web") || strings.Contains(out, "HelmChart/_cluster/app") {
		t.Fatalf("resource column should not embed the namespace:\n%s", out)
	}
}

func TestWriteFindingsTableWrapsLongValuesWithinWidth(t *testing.T) {
	longName := strings.Repeat("a", 140)
	in := []findings.Finding{{
		RuleID: "HT-TEST-0001", Title: strings.Repeat("long title word ", 20),
		Severity: findings.SeverityHigh, Category: findings.CategoryMisconfig,
		Resource: findings.ResourceRef{Kind: "Deployment", Namespace: "default", Name: longName},
	}}
	var buf bytes.Buffer
	if !writeFindingsTable(&buf, in, 100, false) {
		t.Fatal("expected the table to fit at width 100")
	}
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) < 3 {
		t.Fatalf("expected a multi-line wrapped row, got:\n%s", buf.String())
	}
	for _, line := range lines {
		if got := runeLen(line); got > 100 {
			t.Fatalf("line exceeds 100 columns (%d): %q", got, line)
		}
	}
	if strings.Contains(buf.String(), "...") {
		t.Fatalf("table output must not truncate values:\n%s", buf.String())
	}
}

func TestWriteFindingsTableUsesSeverityColors(t *testing.T) {
	in := []findings.Finding{{
		RuleID: "HT-SEC-001", Title: "Container is privileged",
		Severity: findings.SeverityCritical, Category: findings.CategorySecurity,
		Resource: findings.ResourceRef{Kind: "Deployment", Namespace: "prod", Name: "web"},
	}}
	var buf bytes.Buffer
	if !writeFindingsTable(&buf, in, 100, true) {
		t.Fatal("expected the table to fit at width 100")
	}
	if !strings.Contains(buf.String(), ansiBoldRed) {
		t.Fatalf("expected critical severity color, got %q", buf.String())
	}
	if !strings.Contains(buf.String(), ansiReset) {
		t.Fatalf("expected color reset, got %q", buf.String())
	}
}

func TestWriteFindingsTableFallsBackWhenNarrow(t *testing.T) {
	in := []findings.Finding{{
		RuleID: "HT-SEC-001", Title: "Container is privileged",
		Severity: findings.SeverityHigh, Category: findings.CategorySecurity,
		Resource: findings.ResourceRef{Kind: "Deployment", Namespace: "prod", Name: "web"},
	}}
	var buf bytes.Buffer
	if writeFindingsTable(&buf, in, 60, false) {
		t.Fatal("expected the table to fall back at width 60")
	}
	if buf.Len() != 0 {
		t.Fatalf("fallback must not write a partial table, got %q", buf.String())
	}

	var stacked bytes.Buffer
	writeStackedFindings(&stacked, in, 60, false)
	for _, want := range []string{"HIGH", "HT-SEC-001", "SECURITY", "Resource:", "Title:"} {
		if !strings.Contains(stacked.String(), want) {
			t.Fatalf("missing %q in stacked output:\n%s", want, stacked.String())
		}
	}
}

func TestWrapCellHardSplitsLongTokens(t *testing.T) {
	lines := wrapCell(strings.Repeat("a", 25), 10)
	if len(lines) != 3 {
		t.Fatalf("expected 3 chunks, got %v", lines)
	}
	for _, line := range lines {
		if runeLen(line) > 10 {
			t.Fatalf("chunk exceeds width: %q", line)
		}
	}
	if strings.Join(lines, "") != strings.Repeat("a", 25) {
		t.Fatalf("wrapping lost characters: %v", lines)
	}
}
