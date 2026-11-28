package findings

import (
	"sort"
	"strings"
)

// Category describes the type of issue a finding represents. It is separate
// from Severity: severity is the risk level, category is the kind of problem.
//
// Values are stored and serialized in their canonical upper-case form so JSON,
// terminal output, and external scanner adapters all agree on the same names.
type Category string

const (
	// CategoryVulnerability is a known vulnerable package or component
	// (for example a Trivy CVE).
	CategoryVulnerability Category = "VULNERABILITY"
	// CategorySecurity is an active security weakness: privileged containers,
	// host namespaces, embedded credentials, dangerous capabilities, ...
	CategorySecurity Category = "SECURITY"
	// CategoryMisconfig is an incorrect or incomplete configuration that is
	// not directly exploitable on its own (unmatched selectors, mutable tags,
	// missing runAsNonRoot, ...).
	CategoryMisconfig Category = "MISCONFIG"
	// CategoryNetwork covers service exposure, selectors, and NetworkPolicy.
	CategoryNetwork Category = "NETWORK"
	// CategoryRBAC covers Kubernetes authorization resources and bindings.
	CategoryRBAC Category = "RBAC"
	// CategoryReliability covers availability and resource-management issues
	// such as missing limits or missing probes.
	CategoryReliability Category = "RELIABILITY"
	// CategoryStorage covers persistent storage coverage and claims.
	CategoryStorage Category = "STORAGE"
	// CategoryCompliance covers declared-versus-live drift and policy
	// conformance observations.
	CategoryCompliance Category = "COMPLIANCE"

	// CategoryConfiguration is deprecated: use CategoryMisconfig. It is kept as
	// an alias so older call sites and reports keep compiling and rendering.
	CategoryConfiguration = CategoryMisconfig
)

// categoryOrder is the display order for category summary blocks. Security
// relevant categories come first; informational coverage categories come last.
var categoryOrder = []Category{
	CategoryVulnerability,
	CategorySecurity,
	CategoryMisconfig,
	CategoryNetwork,
	CategoryRBAC,
	CategoryStorage,
	CategoryReliability,
	CategoryCompliance,
}

// categoryLabels maps every supported category to its canonical display label.
// All report-facing names live here so no renderer hardcodes its own labels.
var categoryLabels = map[Category]string{
	CategoryVulnerability: "VULNERABILITY",
	CategorySecurity:      "SECURITY",
	CategoryMisconfig:     "MISCONFIG",
	CategoryNetwork:       "NETWORK",
	CategoryRBAC:          "RBAC",
	CategoryStorage:       "STORAGE",
	CategoryReliability:   "RELIABILITY",
	CategoryCompliance:    "COMPLIANCE",
}

// legacyCategoryNames maps pre-taxonomy values (and common synonyms) onto the
// canonical categories so old JSON reports keep rendering consistently.
var legacyCategoryNames = map[string]Category{
	"configuration":    CategoryMisconfig,
	"misconfig":        CategoryMisconfig,
	"misconfiguration": CategoryMisconfig,
	"security":         CategorySecurity,
	"vulnerability":    CategoryVulnerability,
	"network":          CategoryNetwork,
	"rbac":             CategoryRBAC,
	"reliability":      CategoryReliability,
	"storage":          CategoryStorage,
	"compliance":       CategoryCompliance,
}

// Normalize returns the canonical category for c, accepting legacy Title-case
// values and whitespace. Unknown non-empty values are returned upper-cased so
// they are never silently dropped; empty values become "UNCATEGORIZED".
func Normalize(c Category) Category {
	key := strings.ToLower(strings.TrimSpace(string(c)))
	if norm, ok := legacyCategoryNames[key]; ok {
		return norm
	}
	if key == "" {
		return Category("UNCATEGORIZED")
	}
	return Category(strings.ToUpper(strings.TrimSpace(string(c))))
}

// Label returns the canonical display label for a category.
func (c Category) Label() string {
	norm := Normalize(c)
	if label, ok := categoryLabels[norm]; ok {
		return label
	}
	return string(norm)
}

// CategoryRank returns a stable ordering rank for a category, used by summary
// blocks and optional grouping. Unknown categories sort after known ones.
func CategoryRank(c Category) int {
	norm := Normalize(c)
	for i, known := range categoryOrder {
		if known == norm {
			return i
		}
	}
	return len(categoryOrder)
}

// CategoriesInOrder returns the canonical categories in display order.
func CategoriesInOrder() []Category {
	out := make([]Category, len(categoryOrder))
	copy(out, categoryOrder)
	return out
}

// SortCategories sorts categories by canonical display rank, then name.
func SortCategories(in []Category) []Category {
	out := append([]Category(nil), in...)
	sort.Slice(out, func(i, j int) bool {
		ri, rj := CategoryRank(out[i]), CategoryRank(out[j])
		if ri != rj {
			return ri < rj
		}
		return out[i].Label() < out[j].Label()
	})
	return out
}
