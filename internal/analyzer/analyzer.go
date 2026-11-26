package analyzer

import (
	"context"

	"github.com/helmtrace/helmtrace/internal/findings"
)

// Input contains normalized data for analyzers.
type Input struct {
	ChartPath string
	Namespace string
	// Future gates will add rendered/live resource inventories.
}

// Analyzer defines a HelmTrace-native analysis rule/check.
type Analyzer interface {
	Name() string
	Analyze(ctx context.Context, input Input) ([]findings.Finding, []findings.CheckResult, error)
}
