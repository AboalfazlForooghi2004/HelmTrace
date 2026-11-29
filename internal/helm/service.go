package helm

import (
	"fmt"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
)

// RenderAndInventory renders a chart and builds a normalized inventory.
//
// The inventory includes normal rendered manifests, Helm hook resources, and
// CRDs from the chart's (and subcharts') crds/ directories. Warnings are only
// returned when rendering or inventory normalization genuinely cannot evaluate
// a resource; hooks and CRDs are no longer reported as unsupported.
func (r *Renderer) RenderAndInventory(opts RenderOptions) (*RenderResult, *manifest.Inventory, []string, error) {
	result, err := r.Render(opts)
	if err != nil {
		return nil, nil, nil, err
	}
	files := make([]manifest.RenderedFile, 0, len(result.Files))
	for _, f := range result.Files {
		files = append(files, manifest.RenderedFile{TemplatePath: f.TemplatePath, Content: f.Content, Hook: f.Hook})
	}
	inv, warnings, err := manifest.BuildInventory(result.ChartPath, result.Namespace, files)
	if err != nil {
		return result, nil, warnings, fmt.Errorf("build inventory: %w", err)
	}
	return result, inv, warnings, nil
}
