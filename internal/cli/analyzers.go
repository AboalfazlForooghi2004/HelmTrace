package cli

import (
	"context"
	"strings"

	"github.com/helmtrace/helmtrace/internal/analyzer"
	"github.com/helmtrace/helmtrace/internal/findings"
)

// staticAnalyzers returns the HelmTrace-native analyzers that operate on a
// rendered or release manifest inventory.
func staticAnalyzers() []analyzer.Analyzer {
	return []analyzer.Analyzer{
		analyzer.NewCoreSecurityAnalyzer(),
		analyzer.NewSelectorAnalyzer(),
		analyzer.NewPortConsistencyAnalyzer(),
		analyzer.NewNetworkPolicyAnalyzer(),
		analyzer.NewRBACAnalyzer(),
		analyzer.NewImageAnalyzer(),
		analyzer.NewPVCCoverageAnalyzer(),
	}
}

// runStaticAnalyzers executes all static analyzers and normalizes their check
// results. Analyzer errors are surfaced as failed required checks instead of
// silently producing a clean result. Native Kubernetes security controls (the
// curated Kubescape-compatible subset) always run as part of this set; they are
// never an opt-in or disabled check.
func runStaticAnalyzers(ctx context.Context, input analyzer.Input) ([]findings.Finding, []findings.CheckResult) {
	var allFindings []findings.Finding
	var allChecks []findings.CheckResult
	analyzers := append(staticAnalyzers(), analyzer.NewKubescapeControlAnalyzer())
	for _, a := range analyzers {
		fs, cs, err := a.Analyze(ctx, input)
		if err != nil {
			allChecks = append(allChecks, findings.CheckResult{
				Name:               a.Name(),
				Status:             findings.CheckFailed,
				VerificationMethod: findings.VerificationStatic,
				Required:           true,
				Reason:             "analyzer error",
				Error:              err.Error(),
			})
			continue
		}
		for i := range cs {
			if cs[i].Name == a.Name() {
				cs[i].Required = true
			}
		}
		allFindings = append(allFindings, fs...)
		allChecks = append(allChecks, cs...)
	}
	return allFindings, allChecks
}

// normalizeAnalyzerCheckName strips the mode-specific prefixes that compare and
// analyze add to live analyzer check names.
func normalizeAnalyzerCheckName(name string) string {
	for _, prefix := range []string{"release-live-", "chart-release-"} {
		name = strings.TrimPrefix(name, prefix)
	}
	return name
}

// staticPlaceholderSuperseded reports whether a static placeholder skip is
// obsolete because the equivalent live verification actually completed. The
// static record would otherwise claim that live data was unavailable when it
// was in fact used.
func staticPlaceholderSuperseded(name string, completed map[string]bool) bool {
	switch normalizeAnalyzerCheckName(name) {
	case "selector-live-backends":
		return completed["live-selector-analysis"]
	case "port-runtime-listening":
		return completed["runtime-port-analysis"]
	}
	return false
}

// dropSupersededStaticChecks removes static placeholder skip records whose live
// equivalent completed. Real skips (unrequested runtime evidence, missing API
// access) are preserved.
func dropSupersededStaticChecks(checks []findings.CheckResult) []findings.CheckResult {
	completed := map[string]bool{}
	for _, c := range checks {
		if c.Status == findings.CheckCompleted {
			completed[normalizeAnalyzerCheckName(c.Name)] = true
		}
	}
	out := make([]findings.CheckResult, 0, len(checks))
	for _, c := range checks {
		if c.Status == findings.CheckSkipped && staticPlaceholderSuperseded(c.Name, completed) {
			continue
		}
		out = append(out, c)
	}
	return out
}

// normalizeFindings deduplicates, assigns stable IDs, and applies conservative
// evidence-based correlation.
func normalizeFindings(in []findings.Finding) []findings.Finding {
	out := findings.Deduplicate(in)
	out = findings.AssignIDs(out)
	out = findings.Correlate(out)
	return out
}
