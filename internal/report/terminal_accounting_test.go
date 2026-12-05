package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/helmtrace/helmtrace/internal/findings"
)

func renderToString(t *testing.T, result findings.AnalysisResult) string {
	t.Helper()
	if result.GeneratedAt.IsZero() {
		result.GeneratedAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	var buf bytes.Buffer
	if err := NewTerminalReporter(TerminalOptions{}).Render(&buf, result); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// Every check record must have exactly one outcome and the full report must
// account for all of them, including not_applicable.
func TestFullReportAccountsForNotApplicable(t *testing.T) {
	out := renderToString(t, findings.AnalysisResult{
		Target: findings.AnalysisTarget{ChartPath: "./chart", Namespace: "default", Mode: "analyze"},
		Checks: []findings.CheckResult{
			{Name: "helm-render", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic},
			{Name: "selector-live-backends", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Reason: "live Pod and EndpointSlice backends are not verified by static manifest analysis"},
			{Name: "trivy", Status: findings.CheckFailed, VerificationMethod: findings.VerificationStatic, Reason: "database unavailable"},
			{Name: "pvc-coverage", Status: findings.CheckNotApplicable, VerificationMethod: findings.VerificationStatic, Reason: "release manifest only"},
		},
	})
	for _, want := range []string{
		"Checks: 1 completed · 1 skipped · 1 failed · 1 not applicable (total 4)",
		"Not applicable:",
		"release manifest only",
		"Live selector backends",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %q", want, out)
		}
	}
	if strings.Contains(out, "unrecognized status") {
		t.Fatalf("all four outcomes are defined, so no warning is expected: %q", out)
	}
}

// A record with an unknown status must be surfaced, not silently dropped.
func TestFullReportWarnsWhenCountsDoNotReconcile(t *testing.T) {
	out := renderToString(t, findings.AnalysisResult{
		Target: findings.AnalysisTarget{ChartPath: "./chart", Mode: "scan"},
		Checks: []findings.CheckResult{
			{Name: "helm-render", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic},
			{Name: "mystery", Status: findings.CheckStatus("weird"), VerificationMethod: findings.VerificationStatic},
		},
	})
	if !strings.Contains(out, "Checks: 1 completed · 0 skipped · 0 failed · 0 not applicable (total 2)") {
		t.Fatalf("unexpected header: %q", out)
	}
	if !strings.Contains(out, "WARNING 1 record(s) have an unrecognized status") {
		t.Fatalf("expected reconciliation warning: %q", out)
	}
}

// Runtime skips with different causes must not collapse into one generic label.
func TestRuntimeSkipReasonsRemainDistinct(t *testing.T) {
	out := renderToString(t, findings.AnalysisResult{
		Target: findings.AnalysisTarget{ChartPath: "./chart", Mode: "scan"},
		Checks: []findings.CheckResult{
			{Name: "runtime-evidence", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Reason: "no runtime evidence source configured"},
			{Name: "runtime-port-analysis", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Reason: "listening-socket analysis not performed"},
			{Name: "runtime-port-missing-listeners", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Reason: "declared-port listener comparison not performed"},
			{Name: "runtime-port-dynamics", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Reason: "listener change detection not performed"},
		},
	})
	for _, want := range []string{
		"Runtime evidence — no runtime evidence source configured",
		"Runtime port analysis — listening-socket analysis not performed",
		"Runtime declared-port listeners — declared-port listener comparison not performed",
		"Runtime listener changes — listener change detection not performed",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %q", want, out)
		}
	}
	if strings.Contains(out, "Runtime checks — ") {
		t.Fatalf("runtime skips must not collapse into one generic label: %q", out)
	}
}

// CNI dataplane enforcement is a specific limitation and must be labeled as one,
// not as a failure of live Kubernetes checks generally.
func TestNetworkPolicyEnforcementSkipIsNamed(t *testing.T) {
	out := renderToString(t, findings.AnalysisResult{
		Target: findings.AnalysisTarget{Release: "app", Namespace: "ns", Mode: "analyze"},
		Checks: []findings.CheckResult{
			{Name: "live-networkpolicy-analysis", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI, Required: true},
			{Name: "live-networkpolicy-enforcement", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Required: false,
				Reason: "NetworkPolicy enforcement on the CNI dataplane was not verified: the packet path is not observable through the API"},
		},
	})
	if !strings.Contains(out, "NetworkPolicy enforcement (CNI datapath) — NetworkPolicy enforcement on the CNI dataplane was not verified") {
		t.Fatalf("enforcement limitation must be named specifically: %q", out)
	}
	if !strings.Contains(out, "Result: COMPLETED") {
		t.Fatalf("an optional dataplane limitation must not force INCOMPLETE: %q", out)
	}
}

// The verification header reports per-mode state instead of a flat list that
// implies every listed mode ran.
func TestVerificationSummaryReportsPerModeState(t *testing.T) {
	out := renderToString(t, findings.AnalysisResult{
		Target: findings.AnalysisTarget{Release: "app", Namespace: "ns", Mode: "analyze"},
		Checks: []findings.CheckResult{
			{Name: "helm-render", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic},
			{Name: "live-networkpolicy-analysis", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI},
			{Name: "live-networkpolicy-enforcement", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI, Required: false, Reason: "dataplane not observable"},
			{Name: "runtime-evidence", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime, Reason: "not requested"},
		},
	})
	for _, want := range []string{
		"Verification: static=completed (1 check)",
		"kubernetes-api=completed (1 check)",
		"runtime=not verified",
		"dataplane-enforcement=not verified",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %q", want, out)
		}
	}
	if strings.Contains(out, "Verification: kubernetes-api, static") {
		t.Fatalf("flat verification list must be replaced by per-mode state: %q", out)
	}
}
