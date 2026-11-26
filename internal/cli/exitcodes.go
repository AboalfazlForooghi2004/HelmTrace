package cli

import "github.com/helmtrace/helmtrace/internal/findings"

// Exit codes as documented by the plan.
const (
	ExitSuccess         = 0 // analysis completed; no findings at/above threshold and no incomplete required checks
	ExitFindings        = 1 // analysis completed; findings meet/exceed threshold
	ExitUsage           = 2 // invalid arguments or configuration
	ExitOperational     = 3 // analysis could not complete due to operational error
	ExitChecksIncomplete = 4 // one or more required scanners/checks failed or were skipped/incomplete
)

// ExitCodeForResult computes the process exit code for an analysis result.
func ExitCodeForResult(result findings.AnalysisResult, threshold findings.Severity) int {
	if result.HasIncompleteChecks() {
		return ExitChecksIncomplete
	}
	if result.HasFindingsAtOrAbove(threshold) {
		return ExitFindings
	}
	return ExitSuccess
}
