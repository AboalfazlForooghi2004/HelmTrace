package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/helmtrace/helmtrace/internal/findings"
)

func decodeJSONReport(t *testing.T, result findings.AnalysisResult) map[string]any {
	t.Helper()
	var buf bytes.Buffer
	if err := NewJSONReporter(false).Render(&buf, result); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, buf.String())
	}
	return doc
}

func TestJSONReporterEmptyResultUsesArraysAndZeroCounts(t *testing.T) {
	doc := decodeJSONReport(t, findings.AnalysisResult{ToolVersion: "v0.1.0", GeneratedAt: time.Unix(0, 0).UTC()})
	if doc["schemaVersion"].(float64) != JSONSchemaVersion {
		t.Fatalf("schemaVersion = %v", doc["schemaVersion"])
	}
	for _, key := range []string{"findings", "checks"} {
		arr, ok := doc[key].([]any)
		if !ok || len(arr) != 0 {
			t.Fatalf("%s must be an empty array, got %#v", key, doc[key])
		}
	}
	summary := doc["summary"].(map[string]any)
	if summary["result"] != "clean" || summary["total"].(float64) != 0 {
		t.Fatalf("unexpected summary %#v", summary)
	}
	bySev := summary["bySeverity"].(map[string]any)
	for _, sev := range []string{"Critical", "High", "Medium", "Low", "Info"} {
		if v, ok := bySev[sev]; !ok || v.(float64) != 0 {
			t.Fatalf("bySeverity[%s] must be present and 0, got %#v", sev, bySev)
		}
	}
}

func TestJSONReporterSummaryAndResult(t *testing.T) {
	result := findings.AnalysisResult{
		Findings: []findings.Finding{
			{RuleID: "HT-SEC-001", Severity: findings.SeverityCritical, Category: findings.Category("SECURITY"), Evidence: "a<b && c>d"},
			{RuleID: "HT-SEC-009", Severity: findings.SeverityHigh, Category: findings.Category("SECURITY")},
			{RuleID: "HT-SVC-002", Severity: findings.SeverityMedium, Category: findings.Category("MISCONFIG")},
		},
		Checks: []findings.CheckResult{{Name: "helm-render", Status: findings.CheckCompleted}},
	}
	doc := decodeJSONReport(t, result)
	summary := doc["summary"].(map[string]any)
	if summary["result"] != "findings" || summary["total"].(float64) != 3 {
		t.Fatalf("unexpected summary %#v", summary)
	}
	if summary["bySeverity"].(map[string]any)["Critical"].(float64) != 1 {
		t.Fatalf("unexpected bySeverity %#v", summary["bySeverity"])
	}
	if summary["byCategory"].(map[string]any)["SECURITY"].(float64) != 2 {
		t.Fatalf("unexpected byCategory %#v", summary["byCategory"])
	}
	first := doc["findings"].([]any)[0].(map[string]any)
	if first["ruleId"] != "HT-SEC-001" || first["evidence"] != "a<b && c>d" {
		t.Fatalf("finding fields not preserved: %#v", first)
	}

	var raw bytes.Buffer
	_ = NewJSONReporter(false).Render(&raw, result)
	if strings.Contains(raw.String(), "\\u003c") || strings.Contains(raw.String(), "\\u0026") {
		t.Fatalf("evidence must not be HTML-escaped: %s", raw.String())
	}
}

func TestJSONReporterIncompleteResult(t *testing.T) {
	result := findings.AnalysisResult{
		Findings: []findings.Finding{{RuleID: "HT-SEC-001", Severity: findings.SeverityCritical}},
		Checks:   []findings.CheckResult{{Name: "kubernetes-api-pods", Status: findings.CheckFailed, Required: true}},
	}
	summary := decodeJSONReport(t, result)["summary"].(map[string]any)
	if summary["result"] != "incomplete" {
		t.Fatalf("failed required check must give result=incomplete, got %#v", summary)
	}
}

func TestJSONReporterEscapesTerminalControlCharacters(t *testing.T) {
	var buf bytes.Buffer
	err := NewJSONReporter(false).Render(&buf, findings.AnalysisResult{
		Findings: []findings.Finding{{RuleID: "X", Evidence: "\x1b[31mred\x1b[0m"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(buf.String(), '\x1b') {
		t.Fatalf("raw ESC byte must not reach the output: %q", buf.String())
	}
}
