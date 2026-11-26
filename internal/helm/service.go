package helm

import (
	"fmt"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
)

// RenderAndInventory renders a chart and builds a normalized inventory.
func (r *Renderer) RenderAndInventory(opts RenderOptions) (*RenderResult, *manifest.Inventory, []string, error) {
	result, err := r.Render(opts)
	if err != nil {
		return nil, nil, nil, err
	}
	files := make([]manifest.RenderedFile, 0, len(result.Files))
	for _, f := range result.Files {
		files = append(files, manifest.RenderedFile{TemplatePath: f.TemplatePath, Content: f.Content})
	}
	inv, warnings, err := manifest.BuildInventory(result.ChartPath, result.Namespace, files)
	if err != nil {
		return result, nil, warnings, fmt.Errorf("build inventory: %w", err)
	}
	warnings = append([]string{
		"hooks are not rendered in Gate 2 Part 1; hook resources are not analyzed",
		"CRDs are not included in Gate 2 Part 1 render; CRD resources may be unverified",
	}, warnings...)
	return result, inv, warnings, nil
}
