package trivy

import (
	"context"
	"errors"
	"fmt"

	"github.com/helmtrace/helmtrace/internal/analyzer"
	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
	"github.com/helmtrace/helmtrace/internal/security"
)

// Scan implements security.Scanner by scanning the image references supplied in
// ScanInput.Images. Findings from successful scans are returned; if any image
// could not be scanned (unavailable binary, database/cache failure, parse
// error) the per-image failures are returned as a joined error so callers can
// report an incomplete scan instead of a clean result.
func (a *Adapter) Scan(ctx context.Context, input security.ScanInput) ([]findings.Finding, error) {
	var all []findings.Finding
	var failures []error
	for _, img := range input.Images {
		fs, check := a.ScanImage(ctx, img)
		all = append(all, fs...)
		if check.Status != findings.CheckCompleted {
			failures = append(failures, fmt.Errorf("image %s: %s: %s", img, check.Status, check.Reason))
		}
	}
	if len(failures) > 0 {
		return all, errors.Join(failures...)
	}
	return all, nil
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
