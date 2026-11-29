package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/helmtrace/helmtrace/internal/findings"
)

func TestRenderFullNoFindings(t *testing.T) {
	r := NewTerminalReporter(TerminalOptions{})
	var buf bytes.Buffer
	err := r.Render(&buf, findings.AnalysisResult{
		ToolVersion: "0.2.0-dev",
		Target:      findings.AnalysisTarget{ChartPath: "./chart", Namespace: "default", Mode: "scan"},
		GeneratedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		Checks:      []findings.CheckResult{{Name: "helm-render", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic}},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"HelmTrace Scan Report", "Result: COMPLETED - no findings in completed checks", "Checks: 1 completed · 0 skipped · 0 failed"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %q", want, out)
		}
	}
	if strings.Contains(out, "helm-render: completed [static]") {
		t.Fatalf("default output should not print detailed check status: %q", out)
	}
}

func TestRenderDefaultCheckSummaryShowsImportantSkips(t *testing.T) {
	r := NewTerminalReporter(TerminalOptions{})
	var buf bytes.Buffer
	err := r.Render(&buf, findings.AnalysisResult{
		Target:      findings.AnalysisTarget{ChartPath: "./chart", Namespace: "default", Mode: "scan"},
		GeneratedAt: time.Now(),
		Checks: []findings.CheckResult{
			{Name: "helm-render", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic},
			{Name: "hooks-coverage", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationStatic, Reason: "hooks are not rendered"},
			{Name: "crds-coverage", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationStatic, Reason: "CRDs are not included"},
			{Name: "kubescape-controls", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic, Reason: "evaluated workloads against native Kubernetes security controls"},
			{Name: "trivy", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationStatic, Reason: "image scan not requested; use --image-scan"},
			{Name: "kubernetes-api-live-state", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Reason: "requires a live cluster"},
			{Name: "runtime-observation", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Reason: "no runtime evidence available"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"Checks: 2 completed · 5 skipped · 0 failed",
		"Skipped:",
		"Trivy — image scan not requested; use --image-scan",
		"Live Kubernetes checks — requires a live cluster",
		"Runtime checks — no runtime evidence available",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %q", want, out)
		}
	}
	if strings.Contains(out, "Native Kubernetes Security Controls") {
		t.Fatalf("completed native controls must not be listed as skipped: %q", out)
	}
	for _, forbidden := range []string{"disabled", "--enable-kubescape", "--enable-trivy"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("native controls and image scanning must not be reported as disabled: %q", out)
		}
	}
	for _, hidden := range []string{"hooks-coverage", "crds-coverage"} {
		if strings.Contains(out, hidden) {
			t.Fatalf("low-value coverage check %q should be hidden by default: %q", hidden, out)
		}
	}
}

func TestRenderVerboseShowsDetailedCheckStatus(t *testing.T) {
	r := NewTerminalReporter(TerminalOptions{Verbose: true})
	var buf bytes.Buffer
	err := r.Render(&buf, findings.AnalysisResult{
		Target:      findings.AnalysisTarget{ChartPath: "./chart", Mode: "scan"},
		GeneratedAt: time.Now(),
		Checks: []findings.CheckResult{
			{Name: "helm-render", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic},
			{Name: "hooks-coverage", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationStatic, Reason: "hooks are not rendered"},
			{Name: "kubescape-controls", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic, Reason: "native Kubernetes security controls completed"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"Checks: 2 completed · 1 skipped · 0 failed",
		"Check Status",
		"helm-render: completed [static]",
		"hooks-coverage: skipped [static]",
		"kubescape-controls: completed [static]",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in verbose output %q", want, out)
		}
	}
	if strings.Contains(out, "disabled") {
		t.Fatalf("native controls must never be reported as disabled: %q", out)
	}
}

func TestRenderCompactResourceOmitsNamespace(t *testing.T) {
	r := NewTerminalReporter(TerminalOptions{Compact: true})
	var buf bytes.Buffer
	err := r.Render(&buf, findings.AnalysisResult{
		Target: findings.AnalysisTarget{ChartPath: "./chart", Mode: "scan"},
		Findings: []findings.Finding{{
			RuleID: "HT-SEC-001", Severity: findings.SeverityHigh, Title: "Privileged",
			Resource: findings.ResourceRef{Kind: "Deployment", Namespace: "default", Name: "override-app"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "resource=Deployment/override-app") {
		t.Fatalf("expected compact resource, got %q", out)
	}
	if !strings.Contains(out, "namespace=default") {
		t.Fatalf("expected namespace to be reported separately, got %q", out)
	}
	if strings.Contains(out, "resource=Deployment/default/override-app") {
		t.Fatalf("resource should not embed the namespace: %q", out)
	}
}

func TestRenderCompact(t *testing.T) {
	r := NewTerminalReporter(TerminalOptions{Compact: true})
	var buf bytes.Buffer
	err := r.Render(&buf, findings.AnalysisResult{Target: findings.AnalysisTarget{ChartPath: "./chart", Mode: "scan"}, GeneratedAt: time.Now(), Findings: []findings.Finding{{RuleID: "HT-SEC-001", Severity: findings.SeverityHigh, Title: "Privileged", VerificationMethod: findings.VerificationStatic, VerificationStatus: findings.StatusConfirmed, Resource: findings.ResourceRef{Kind: "Deployment", Name: "web"}}}, Checks: []findings.CheckResult{{Name: "helm-render", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic}}})
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "finding severity=High rule=HT-SEC-001") {
		t.Fatalf("unexpected: %q", out)
	}
	if !strings.Contains(out, "result=findings") {
		t.Fatalf("unexpected: %q", out)
	}
}

func TestRenderFailedOptionalCheckIsIncomplete(t *testing.T) {
	r := NewTerminalReporter(TerminalOptions{})
	var buf bytes.Buffer
	err := r.Render(&buf, findings.AnalysisResult{Target: findings.AnalysisTarget{ChartPath: "./chart", Mode: "scan"}, GeneratedAt: time.Now(), Checks: []findings.CheckResult{{Name: "trivy:nginx", Status: findings.CheckFailed, VerificationMethod: findings.VerificationStatic, Required: false, Reason: "db unavailable"}}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "Result: INCOMPLETE") {
		t.Fatalf("expected incomplete result, got %q", buf.String())
	}
}

func TestRenderShowsEffectiveConfiguration(t *testing.T) {
	r := NewTerminalReporter(TerminalOptions{})
	var buf bytes.Buffer
	err := r.Render(&buf, findings.AnalysisResult{
		ToolVersion: "0.2.0-dev",
		Target: findings.AnalysisTarget{
			ChartPath: "./chart", ChartVersion: "1.2.3", Namespace: "prod", Mode: "scan",
			ValuesFiles: []string{"values.yaml", "values-prod.yaml"}, SetOverrides: 2,
		},
		GeneratedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"Chart version: 1.2.3",
		"Values files: values.yaml, values-prod.yaml",
		"Set overrides: 2 (values not printed)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %q", want, out)
		}
	}
}

func TestWrapWidthFallsBackForBuffers(t *testing.T) {
	var buf bytes.Buffer
	if got := wrapWidthFor(&buf); got != 100 {
		t.Fatalf("expected fallback width 100, got %d", got)
	}
}

func TestRenderFullNoColorTable(t *testing.T) {
	r := NewTerminalReporter(TerminalOptions{NoColor: true})
	var buf bytes.Buffer
	err := r.Render(&buf, findings.AnalysisResult{
		Target:      findings.AnalysisTarget{ChartPath: "./chart", Namespace: "prod", Mode: "scan"},
		GeneratedAt: time.Now(),
		Findings: []findings.Finding{{
			RuleID: "HT-PVC-001", Title: "No chart-defined PersistentVolumeClaim found",
			Severity: findings.SeverityInfo, Category: findings.CategoryStorage,
			Source: "HelmTrace", VerificationMethod: findings.VerificationStatic, VerificationStatus: findings.StatusInferred,
			Resource: findings.ResourceRef{Kind: "HelmChart", Name: "app"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"SEVERITY", "ID", "CATEGORY", "RESOURCE", "TITLE", "STORAGE", "Finding Details"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %q", want, out)
		}
	}
	if strings.Contains(out, "\033[") {
		t.Fatalf("expected no ANSI escapes with --no-color, got %q", out)
	}
}

func TestRenderCompactIncludesCategory(t *testing.T) {
	r := NewTerminalReporter(TerminalOptions{Compact: true})
	var buf bytes.Buffer
	err := r.Render(&buf, findings.AnalysisResult{
		Target: findings.AnalysisTarget{ChartPath: "./chart", Mode: "scan"},
		Findings: []findings.Finding{{
			RuleID: "HT-PVC-001", Severity: findings.SeverityInfo, Category: findings.CategoryStorage,
			Title: "No chart-defined PVC", Resource: findings.ResourceRef{Kind: "HelmChart", Name: "app"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "category=STORAGE") {
		t.Fatalf("expected category in compact output: %q", buf.String())
	}
}

func TestSanitizeRedactsSecret(t *testing.T) {
	got := sanitize("password=hunter2 token=abc")
	if strings.Contains(got, "hunter2") || strings.Contains(got, "abc") {
		t.Fatalf("expected redaction, got %q", got)
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected redaction marker, got %q", got)
	}
}
