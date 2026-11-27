package analyzer

import (
	"sort"
	"strings"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
)

// CollectImages extracts unique container/init/ephemeral image references from inventory.
func CollectImages(inv *manifest.Inventory) []string {
	if inv == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, r := range inv.Resources {
		pt, ok := extractPodTemplate(r)
		if !ok {
			continue
		}
		for _, c := range pt.Containers {
			img := strings.TrimSpace(c.Image)
			if img == "" || seen[img] {
				continue
			}
			seen[img] = true
			out = append(out, img)
		}
	}
	sort.Strings(out)
	return out
}
