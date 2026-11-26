package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/helmtrace/helmtrace/internal/findings"
)

func TestTerminalReporter_Full(t *testing.T) {
	var buf bytes.Buffer
	r := NewTerminalReporter(TerminalOptions{})
	result := findings.AnalysisResult{
		ToolVersion: "0.1.0-dev",
		Target:      findings.AnalysisTarget{ChartPath: "./chart", Namespace: "default", Mode: "scan"},
		GeneratedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		Findings:    []findings.Finding{{RuleID: "HT-SEC-001", Title: "Privileged", Severity: findings.SeverityCritical, Category: findings.CategorySecurity, Source: "HelmTrace", VerificationMethod: findings.VerificationStatic, VerificationStatus: findings.StatusConfirmed, EvidenceSource: findings.EvidenceSource{Type: "manifest", Reference: "templates/deploy.yaml"}, Resource: findings.ResourceRef{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "default", Name: "web", Container: "app"}, Description: "desc", Evidence: "evidence", Recommendation: "fix"}},
		Checks:      []findings.CheckResult{{Name: "helm-render", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic, Reason: "ok"}, {Name: "kubernetes-api-live-state", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Reason: "no cluster"}},
	}
	if err := r.Render(&buf, result); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"HelmTrace Scan Report", "Critical=1", "HT-SEC-001", "Verification: static/Confirmed", "EvidenceSource: type=manifest", "kubernetes-api-live-state: skipped [kubernetes-api]", "INCOMPLETE"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %s", want, out)
		}
	}
}

func TestTerminalReporter_Compact(t *testing.T) {
	var buf bytes.Buffer
	r := NewTerminalReporter(TerminalOptions{Compact: true})
	result := findings.AnalysisResult{Target: findings.AnalysisTarget{ChartPath: "./chart"}, Checks: []findings.CheckResult{{Name: "a", Status: findings.CheckCompleted}}}
	if err := r.Render(&buf, result); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "result=clean") {
		t.Fatalf("unexpected compact output: %s", out)
	}
}

func TestTerminalReporter_RedactsSecrets(t *testing.T) {
	var buf bytes.Buffer
	r := NewTerminalReporter(TerminalOptions{})
	result := findings.AnalysisResult{Target: findings.AnalysisTarget{ChartPath: "./chart", Mode: "scan"}, Checks: []findings.CheckResult{{Name: "c", Status: findings.CheckCompleted}}, Findings: []findings.Finding{{RuleID: "R1", Title: "t", Severity: findings.SeverityLow, Category: findings.CategoryConfiguration, Source: "HelmTrace", VerificationMethod: findings.VerificationStatic, VerificationStatus: findings.StatusConfirmed, EvidenceSource: findings.EvidenceSource{Type: "manifest"}, Resource: findings.ResourceRef{Kind: "ConfigMap", Name: "cm"}, Evidence: "password=supersecret token=abc"}}}
	if err := r.Render(&buf, result); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "supersecret") || strings.Contains(out, "token=abc") {
		t.Fatalf("expected redacted output, got %s", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected redaction marker, got %s", out)
	}
}
