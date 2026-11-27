package trivy

import (
	"context"
	"fmt"

	"github.com/helmtrace/helmtrace/internal/analyzer"
	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
	"github.com/helmtrace/helmtrace/internal/security"
)

// Scan implements security.Scanner by scanning images discovered in rendered manifests.
// It expects RenderedPath to be empty; callers should provide images via Inventory in future.
// For CLI adapter compatibility, Scan is a best-effort placeholder returning skipped when no images.
func (a *Adapter) Scan(ctx context.Context, input security.ScanInput) ([]findings.Finding, error) {
	// Best-effort: scan is image-based; without manifest content we cannot extract images.
	// CLI scan path uses ScanImage directly with extracted images.
	_ = ctx
	_ = input
	return nil, fmt.Errorf("trivy adapter requires image list; use ScanImage with rendered inventory images")
}

// ScanInventoryImages scans all images from an inventory.
func (a *Adapter) ScanInventoryImages(ctx context.Context, inv *manifest.Inventory) ([]findings.Finding, []findings.CheckResult) {
	images := analyzer.CollectImages(inv)
	if len(images) == 0 {
		return nil, []findings.CheckResult{{Name: "trivy", Status: findings.CheckNotApplicable, VerificationMethod: findings.VerificationStatic, Reason: "no container images found for scanning"}}
	}
	var all []findings.Finding
	var checks []findings.CheckResult
	for _, img := range images {
		fs, check := a.ScanImage(ctx, img)
		checks = append(checks, check)
		all = append(all, fs...)
	}
	return all, checks
}
