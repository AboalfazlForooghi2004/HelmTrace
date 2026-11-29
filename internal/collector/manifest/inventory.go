package manifest

import (
	"fmt"
	"strings"
)

// BuildInventory normalizes rendered files into a resource inventory.
//
// Resources are de-duplicated by identity (apiVersion/kind/namespace/name) so
// that combining normal manifests, Helm hooks, and CRDs from crds/ directories
// never produces duplicate resources. The first occurrence in file order wins,
// and a warning is emitted for each skipped duplicate.
func BuildInventory(chartPath, defaultNamespace string, files []RenderedFile) (*Inventory, []string, error) {
	inv := &Inventory{ChartPath: chartPath, Namespace: defaultNamespace}
	var warnings []string
	seen := map[string]string{}
	for _, f := range files {
		resources, w, err := ParseYAMLDocuments(strings.NewReader(f.Content), ParseOptions{
			ChartPath:        chartPath,
			DefaultNamespace: defaultNamespace,
			TemplatePath:     f.TemplatePath,
			Hook:             f.Hook,
		})
		if err != nil {
			return nil, warnings, fmt.Errorf("parse rendered file %q: %w", f.TemplatePath, err)
		}
		warnings = append(warnings, w...)
		for _, resource := range resources {
			id := resource.Identity()
			if first, ok := seen[id]; ok {
				warnings = append(warnings, fmt.Sprintf("skipped duplicate resource %s from %s (already included from %s)", id, resource.Source.TemplatePath, first))
				continue
			}
			seen[id] = resource.Source.TemplatePath
			inv.Resources = append(inv.Resources, resource)
		}
	}
	return inv, warnings, nil
}

// RenderedFile mirrors the renderer output to avoid cross-package coupling in this package.
type RenderedFile struct {
	TemplatePath string
	Content      string
	// Hook marks files produced from Helm hook templates.
	Hook bool
}
