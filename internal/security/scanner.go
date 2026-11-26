package security

import (
	"context"

	"github.com/helmtrace/helmtrace/internal/findings"
)

// ScanInput contains data needed by scanner adapters.
type ScanInput struct {
	ChartPath      string
	RenderedPath   string
	Namespace      string
	ValuesFiles    []string
}

// Scanner defines the interface for external security scanners.
type Scanner interface {
	Name() string
	Available(ctx context.Context) (bool, string, error)
	Scan(ctx context.Context, input ScanInput) ([]findings.Finding, error)
}
