package analyzer

import (
	"context"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

// Input contains normalized data for analyzers.
type Input struct {
	ChartPath         string
	Namespace         string
	Inventory         *manifest.Inventory
	RenderedInventory *manifest.Inventory
	LiveInventory     *manifest.Inventory
	LiveChecks        []findings.CheckResult
}

// Analyzer defines a HelmTrace-native analysis rule/check.
type Analyzer interface {
	Name() string
	Analyze(ctx context.Context, input Input) ([]findings.Finding, []findings.CheckResult, error)
}
