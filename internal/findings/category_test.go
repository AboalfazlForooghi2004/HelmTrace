package findings

import "testing"

func TestCategoryLabelsAreCanonical(t *testing.T) {
	cases := map[Category]string{
		CategorySecurity:      "SECURITY",
		CategoryMisconfig:     "MISCONFIG",
		CategoryVulnerability: "VULNERABILITY",
		CategoryNetwork:       "NETWORK",
		CategoryRBAC:          "RBAC",
		CategoryReliability:   "RELIABILITY",
		CategoryStorage:       "STORAGE",
		CategoryCompliance:    "COMPLIANCE",
	}
	for category, want := range cases {
		if got := category.Label(); got != want {
			t.Fatalf("Label(%q) = %q, want %q", category, got, want)
		}
	}
}

func TestNormalizeLegacyCategoryValues(t *testing.T) {
	cases := map[Category]Category{
		"Configuration": CategoryMisconfig,
		"Security":      CategorySecurity,
		"Network":       CategoryNetwork,
		"Reliability":   CategoryReliability,
		"security":      CategorySecurity,
		"  Storage ":    CategoryStorage,
	}
	for in, want := range cases {
		if got := Normalize(in); got != want {
			t.Fatalf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Normalize(""); got != Category("UNCATEGORIZED") {
		t.Fatalf("Normalize(empty) = %q", got)
	}
}

func TestSortCategoriesUsesDisplayOrder(t *testing.T) {
	got := SortCategories([]Category{CategoryCompliance, CategoryStorage, CategorySecurity, CategoryVulnerability})
	want := []Category{CategoryVulnerability, CategorySecurity, CategoryStorage, CategoryCompliance}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("SortCategories = %v, want %v", got, want)
		}
	}
}
