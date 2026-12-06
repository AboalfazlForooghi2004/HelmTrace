package report

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/helmtrace/helmtrace/internal/analyzer"
	"github.com/helmtrace/helmtrace/internal/collector/manifest"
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

func TestSanitizePreservesSafeAutomountBooleans(t *testing.T) {
	for _, input := range []string{
		"container=app securityContext.automountServiceAccountToken=true",
		"container=app securityContext.automountServiceAccountToken=false",
		"serviceAccount.automountServiceAccountToken=<unset>",
		"automountServiceAccountToken=<unset>",
	} {
		if got := sanitize(input); got != input {
			t.Fatalf("safe configuration changed: input=%q got=%q", input, got)
		}
	}
}

func TestSanitizeRedactsCompleteCredentialKeys(t *testing.T) {
	for _, tc := range []struct {
		input   string
		secrets []string
	}{
		{"password=hunter2 token=abc", []string{"hunter2", "abc"}},
		{"db_password=first client_secret=second", []string{"first", "second"}},
		{`{"token":"json-secret","api_key":"key-secret"}`, []string{"json-secret", "key-secret"}},
		{"Authorization: Bearer header-secret", []string{"header-secret"}},
		{"token=first token=second", []string{"first", "second"}},
	} {
		got := sanitize(tc.input)
		for _, secret := range tc.secrets {
			if strings.Contains(got, secret) {
				t.Fatalf("secret %q leaked in %q (from %q)", secret, got, tc.input)
			}
		}
		if !strings.Contains(got, "[REDACTED]") {
			t.Fatalf("expected redaction marker in %q", got)
		}
	}
}

func TestSanitizeDoesNotRedactUnrelatedCamelCaseFields(t *testing.T) {
	input := "serviceAccountTokenAudience=api tokenPath=/var/run/secrets/token"
	got := sanitize(input)
	if got != input {
		t.Fatalf("unrelated camelCase fields were altered: input=%q got=%q", input, got)
	}
}

// The NetworkPolicy recommendation must not suggest a HelmTrace capability that
// does not exist. HelmTrace ingests exported listening-socket evidence only; it
// does not ingest network-flow or packet-drop telemetry.
func TestRenderNetworkPolicyRecommendationDoesNotImplyFlowEnforcementEvidence(t *testing.T) {
	pod := manifest.Resource{
		APIVersion: "v1", Kind: "Pod", Namespace: "ns", Name: "app-1",
		Labels: map[string]string{"app": "app"},
		Raw: map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{
			"name": "app-1", "namespace": "ns",
		}},
	}
	fs, _, err := analyzer.NewLiveNetworkPolicyAnalyzer().Analyze(context.Background(), analyzer.Input{
		Namespace:        "ns",
		LiveInventory:    &manifest.Inventory{Resources: []manifest.Resource{pod}},
		LiveAllResources: []manifest.Resource{pod},
		LiveChecks: []findings.CheckResult{
			{Name: "kubernetes-api-pods", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI},
			{Name: "kubernetes-api-networkpolicies", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var finding findings.Finding
	found := false
	for _, f := range fs {
		if f.RuleID == "HT-NETPOL-001" {
			finding = f
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected HT-NETPOL-001, got %+v", fs)
	}

	r := NewTerminalReporter(TerminalOptions{})
	var buf bytes.Buffer
	if err := r.Render(&buf, findings.AnalysisResult{
		Target:      findings.AnalysisTarget{Namespace: "ns", Mode: "analyze"},
		GeneratedAt: time.Now(),
		Findings:    []findings.Finding{finding},
		Checks: []findings.CheckResult{
			{Name: "live-networkpolicy-analysis", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI},
		},
	}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "HelmTrace does not verify CNI dataplane enforcement") {
		t.Fatalf("recommendation must state the capability gap explicitly: %q", out)
	}
	if strings.Contains(out, "verify enforcement with runtime network-flow evidence") {
		t.Fatalf("recommendation must not imply HelmTrace can verify flow enforcement: %q", out)
	}
	if strings.Contains(out, "--runtime-evidence") {
		t.Fatalf("recommendation must not imply exported runtime evidence verifies CNI enforcement: %q", out)
	}
}

func TestRenderTrivyImageTable(t *testing.T) {
	r := NewTerminalReporter(TerminalOptions{})
	var buf bytes.Buffer
	err := r.Render(&buf, findings.AnalysisResult{
		Target:      findings.AnalysisTarget{ChartPath: "./chart", Mode: "scan"},
		GeneratedAt: time.Now(),
		Findings: []findings.Finding{
			{RuleID: "TRIVY-CVE-1", Severity: findings.SeverityLow, Resource: findings.ResourceRef{Kind: "ContainerImage", Name: "busybox:1.36"}},
		},
		Checks: []findings.CheckResult{
			{Name: "trivy-image:busybox:1.36", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic, Reason: "scanned image busybox:1.36; findings=1"},
			{Name: "trivy-image:nginx:1.25", Status: findings.CheckFailed, VerificationMethod: findings.VerificationStatic, Reason: "scan failed", Error: "java db"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"IMAGE VULNERABILITY SCAN",
		"IMAGE",
		"CRITICAL",
		"TOTAL",
		"busybox:1.36",
		"nginx:1.25",
		"Scan status: Completed",
		"Security result: Findings detected",
		"Scan status: Failed",
		"Security result: Scan failed",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %q", want, out)
		}
	}
}

func TestRenderTrivyImageTableZeroFindings(t *testing.T) {
	r := NewTerminalReporter(TerminalOptions{})
	var buf bytes.Buffer
	err := r.Render(&buf, findings.AnalysisResult{
		Target:      findings.AnalysisTarget{ChartPath: "./chart", Mode: "scan"},
		GeneratedAt: time.Now(),
		Checks: []findings.CheckResult{
			{Name: "trivy-image:clean:1.0", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic, Reason: "scanned image clean:1.0; findings=0"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"clean:1.0",
		"Scan status: Completed",
		"Security result: No findings detected",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %q", want, out)
		}
	}
	if strings.Contains(out, "secure") {
		t.Fatalf("must not claim secure: %q", out)
	}
}

func TestRenderTrivyImageTableLargeNumbers(t *testing.T) {
	r := NewTerminalReporter(TerminalOptions{})
	var buf bytes.Buffer
	findingsList := make([]findings.Finding, 0, 5000)
	for i := 0; i < 5000; i++ {
		findingsList = append(findingsList, findings.Finding{RuleID: "TRIVY-CVE", Severity: findings.SeverityCritical, Resource: findings.ResourceRef{Kind: "ContainerImage", Name: "big:1"}})
	}
	err := r.Render(&buf, findings.AnalysisResult{
		Target:      findings.AnalysisTarget{ChartPath: "./chart", Mode: "scan"},
		GeneratedAt: time.Now(),
		Findings:    findingsList,
		Checks: []findings.CheckResult{
			{Name: "trivy-image:big:1", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic, Reason: "scanned image big:1; findings=1234567"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "big:1") || !strings.Contains(out, "5,000") {
		t.Fatalf("missing formatted counts in %q", out)
	}
}

func TestRenderTrivyImageTableFailedScan(t *testing.T) {
	r := NewTerminalReporter(TerminalOptions{})
	var buf bytes.Buffer
	err := r.Render(&buf, findings.AnalysisResult{
		Target:      findings.AnalysisTarget{ChartPath: "./chart", Mode: "scan"},
		GeneratedAt: time.Now(),
		Checks: []findings.CheckResult{
			{Name: "trivy-image:bad:1", Status: findings.CheckFailed, VerificationMethod: findings.VerificationStatic, Reason: "scan failed", Error: "java db"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"bad:1",
		"Scan status: Failed",
		"Security result: Scan failed",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %q", want, out)
		}
	}
}

func TestRenderTrivyImageTablePartialResults(t *testing.T) {
	r := NewTerminalReporter(TerminalOptions{})
	var buf bytes.Buffer
	err := r.Render(&buf, findings.AnalysisResult{
		Target:      findings.AnalysisTarget{ChartPath: "./chart", Mode: "scan"},
		GeneratedAt: time.Now(),
		Findings: []findings.Finding{
			{RuleID: "TRIVY-CVE-1", Severity: findings.SeverityHigh, Resource: findings.ResourceRef{Kind: "ContainerImage", Name: "ok:1"}},
		},
		Checks: []findings.CheckResult{
			{Name: "trivy-image:ok:1", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic, Reason: "scanned image ok:1; findings=1"},
			{Name: "trivy-image:bad:1", Status: findings.CheckFailed, VerificationMethod: findings.VerificationStatic, Reason: "scan failed", Error: "java db"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"ok:1",
		"bad:1",
		"ok:1: Scan status: Completed",
		"bad:1: Scan status: Failed",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %q", want, out)
		}
	}
}

func TestRenderCompactIncludesCheckErrors(t *testing.T) {
	r := NewTerminalReporter(TerminalOptions{Compact: true})
	var buf bytes.Buffer
	err := r.Render(&buf, findings.AnalysisResult{
		Target: findings.AnalysisTarget{Mode: "scan"},
		Checks: []findings.CheckResult{{
			Name: "trivy", Status: findings.CheckFailed, VerificationMethod: findings.VerificationStatic,
			Reason: "scan failed", Error: "exec: permission denied",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `error="exec: permission denied"`) {
		t.Fatalf("compact output must retain check errors: %q", buf.String())
	}
}

func TestRenderCompactWarnsAboutUnrecognizedCheckStatus(t *testing.T) {
	r := NewTerminalReporter(TerminalOptions{Compact: true})
	var buf bytes.Buffer
	err := r.Render(&buf, findings.AnalysisResult{
		Target: findings.AnalysisTarget{Mode: "scan"},
		Checks: []findings.CheckResult{{Name: "mystery", Status: findings.CheckStatus("unknown")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "unrecognized_status_records=1") {
		t.Fatalf("compact output must surface unreconciled statuses: %q", buf.String())
	}
}
