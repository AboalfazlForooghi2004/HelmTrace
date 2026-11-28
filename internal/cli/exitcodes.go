package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/helmtrace/helmtrace/internal/findings"
)

// Exit codes as documented by the plan.
const (
	ExitSuccess          = 0 // analysis completed; no findings at/above threshold and no incomplete required checks
	ExitFindings         = 1 // analysis completed; findings meet/exceed threshold
	ExitUsage            = 2 // invalid arguments or configuration
	ExitOperational      = 3 // analysis could not complete due to operational error
	ExitChecksIncomplete = 4 // one or more required scanners/checks failed or were skipped/incomplete
)

var errExitCode = errors.New("exit code")

type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string {
	if e.err == nil || errors.Is(e.err, errExitCode) {
		return ""
	}
	return e.err.Error()
}

func (e *exitError) Unwrap() error { return e.err }

func (e *exitError) ExitCode() int { return e.code }

// ExitCodeForResult computes the process exit code for an analysis result.
func ExitCodeForResult(result findings.AnalysisResult, threshold findings.Severity) int {
	if result.HasIncompleteChecks() {
		return ExitChecksIncomplete
	}
	if result.HasFailedChecks() {
		return ExitChecksIncomplete
	}
	if result.HasFindingsAtOrAbove(threshold) {
		return ExitFindings
	}
	return ExitSuccess
}

// ParseFailOn parses a --fail-on severity. "none" disables finding-based
// failures while still preserving incomplete-check exit codes.
func ParseFailOn(value string) (findings.Severity, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "medium":
		return findings.SeverityMedium, nil
	case "critical":
		return findings.SeverityCritical, nil
	case "high":
		return findings.SeverityHigh, nil
	case "low":
		return findings.SeverityLow, nil
	case "info":
		return findings.SeverityInfo, nil
	case "none":
		return "", nil
	default:
		return "", fmt.Errorf("invalid --fail-on value %q (expected critical, high, medium, low, info, or none)", value)
	}
}
