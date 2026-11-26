package manifest

import (
	"fmt"
	"strings"
)

// BuildInventory normalizes rendered files into a resource inventory.
func BuildInventory(chartPath, defaultNamespace string, files []RenderedFile) (*Inventory, []string, error) {
	inv := &Inventory{ChartPath: chartPath, Namespace: defaultNamespace}
	var warnings []string
	for _, f := range files {
		resources, w, err := ParseYAMLDocuments(strings.NewReader(f.Content), ParseOptions{
			ChartPath:        chartPath,
			DefaultNamespace: defaultNamespace,
			TemplatePath:     f.TemplatePath,
		})
		if err != nil {
			return nil, warnings, fmt.Errorf("parse rendered file %q: %w", f.TemplatePath, err)
		}
		warnings = append(warnings, w...)
		inv.Resources = append(inv.Resources, resources...)
	}
	return inv, warnings, nil
}

// RenderedFile mirrors the renderer output to avoid cross-package coupling in this package.
type RenderedFile struct {
	TemplatePath string
	Content      string
}
