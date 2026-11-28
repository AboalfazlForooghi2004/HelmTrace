package cli

import (
	"context"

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
	}
}

// runStaticAnalyzers executes all static analyzers and normalizes their check
// results. Analyzer errors are surfaced as failed required checks instead of
// silently producing a clean result.
func runStaticAnalyzers(ctx context.Context, input analyzer.Input) ([]findings.Finding, []findings.CheckResult) {
	var allFindings []findings.Finding
	var allChecks []findings.CheckResult
	for _, a := range staticAnalyzers() {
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

// normalizeFindings deduplicates, assigns stable IDs, and applies conservative
// evidence-based correlation.
func normalizeFindings(in []findings.Finding) []findings.Finding {
	out := findings.Deduplicate(in)
	out = findings.AssignIDs(out)
	out = findings.Correlate(out)
	return out
}
