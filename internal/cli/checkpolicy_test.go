package cli

import (
	"testing"

	"github.com/helmtrace/helmtrace/internal/findings"
)

// A skipped dataplane-enforcement check is a capability limitation, not a failed
// required evaluation. Skipped checks that indicate missing API access stay
// required; failed checks are always required.
func TestApplyAnalyzerCheckPolicy(t *testing.T) {
	dataplane := findings.CheckResult{Name: "live-networkpolicy-enforcement", Status: findings.CheckSkipped, Required: true}
	applyAnalyzerCheckPolicy(&dataplane)
	if dataplane.Required {
		t.Fatalf("CNI dataplane limitation must not be required: %+v", dataplane)
	}

	selector := findings.CheckResult{Name: "live-selector-analysis", Status: findings.CheckSkipped}
	applyAnalyzerCheckPolicy(&selector)
	if !selector.Required {
		t.Fatalf("a skipped live selector analysis indicates missing required API data: %+v", selector)
	}

	prefixed := findings.CheckResult{Name: "release-live-live-networkpolicy-enforcement", Status: findings.CheckSkipped, Required: true}
	applyAnalyzerCheckPolicy(&prefixed)
	if prefixed.Required {
		t.Fatalf("compare prefixes must not bypass the policy: %+v", prefixed)
	}

	drift := findings.CheckResult{Name: "drift-analysis", Status: findings.CheckSkipped, Required: true}
	applyAnalyzerCheckPolicy(&drift)
	if drift.Required {
		t.Fatalf("drift needs an explicit release baseline and stays optional: %+v", drift)
	}

	failed := findings.CheckResult{Name: "live-networkpolicy-enforcement", Status: findings.CheckFailed}
	applyAnalyzerCheckPolicy(&failed)
	if !failed.Required {
		t.Fatalf("failed analyzer checks are always required: %+v", failed)
	}

	declared := findings.CheckResult{Name: "custom-check", Status: findings.CheckSkipped, Required: true}
	applyAnalyzerCheckPolicy(&declared)
	if !declared.Required {
		t.Fatalf("declared requiredness must be preserved for unlisted checks: %+v", declared)
	}
}

// A static placeholder skip is stale once the equivalent live verification
// completed; real skips must survive.
func TestDropSupersededStaticChecks(t *testing.T) {
	checks := []findings.CheckResult{
		{Name: "selector-live-backends", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationKubernetesAPI},
		{Name: "live-selector-analysis", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationKubernetesAPI},
		{Name: "port-runtime-listening", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime},
		{Name: "runtime-port-analysis", Status: findings.CheckSkipped, VerificationMethod: findings.VerificationRuntime},
	}
	out := dropSupersededStaticChecks(checks)
	if len(out) != 3 {
		t.Fatalf("only the superseded static record must be removed: %+v", out)
	}
	for _, c := range out {
		if c.Name == "selector-live-backends" {
			t.Fatalf("completed live selector analysis supersedes the static skip: %+v", out)
		}
	}
	kept := false
	for _, c := range out {
		if c.Name == "port-runtime-listening" {
			kept = true
		}
	}
	if !kept {
		t.Fatalf("runtime listening skip must stay when runtime analysis was skipped: %+v", out)
	}
}

// Compare prefixes live analyzer checks, so the supersession check must normalize
// them before deciding.
func TestDropSupersededStaticChecksHandlesComparePrefix(t *testing.T) {
	checks := []findings.CheckResult{
		{Name: "selector-live-backends", Status: findings.CheckSkipped},
		{Name: "release-live-live-selector-analysis", Status: findings.CheckCompleted},
	}
	out := dropSupersededStaticChecks(checks)
	if len(out) != 1 || out[0].Name != "release-live-live-selector-analysis" {
		t.Fatalf("prefixed completed live check must supersede the static skip: %+v", out)
	}
}
