package analyzer

import "testing"

func TestSelectorMatchesSpecExpressions(t *testing.T) {
	labels := map[string]string{"app": "web", "tier": "frontend"}
	cases := []struct {
		name   string
		sel    map[string]any
		want   bool
		wantOK bool
	}{
		{"in", map[string]any{"matchExpressions": []any{map[string]any{"key": "tier", "operator": "In", "values": []any{"frontend", "backend"}}}}, true, true},
		{"notin", map[string]any{"matchExpressions": []any{map[string]any{"key": "tier", "operator": "NotIn", "values": []any{"backend"}}}}, true, true},
		{"exists", map[string]any{"matchExpressions": []any{map[string]any{"key": "app", "operator": "Exists"}}}, true, true},
		{"doesnotexist", map[string]any{"matchExpressions": []any{map[string]any{"key": "legacy", "operator": "DoesNotExist"}}}, true, true},
		{"in-fail", map[string]any{"matchExpressions": []any{map[string]any{"key": "tier", "operator": "In", "values": []any{"backend"}}}}, false, true},
		{"notin-missing-key", map[string]any{"matchExpressions": []any{map[string]any{"key": "missing", "operator": "NotIn", "values": []any{"x"}}}}, true, true},
		{"exists-missing-key", map[string]any{"matchExpressions": []any{map[string]any{"key": "missing", "operator": "Exists"}}}, false, true},
		{"doesnotexist-existing-key", map[string]any{"matchExpressions": []any{map[string]any{"key": "app", "operator": "DoesNotExist"}}}, false, true},
		{"combined", map[string]any{"matchLabels": map[string]any{"app": "web"}, "matchExpressions": []any{map[string]any{"key": "tier", "operator": "In", "values": []any{"frontend"}}}}, true, true},
		{"multiple-and", map[string]any{"matchExpressions": []any{map[string]any{"key": "app", "operator": "Exists"}, map[string]any{"key": "tier", "operator": "In", "values": []any{"frontend"}}}}, true, true},
		{"unknown-op", map[string]any{"matchExpressions": []any{map[string]any{"key": "app", "operator": "BadOp", "values": []any{"web"}}}}, false, false},
		{"in-empty-values", map[string]any{"matchExpressions": []any{map[string]any{"key": "app", "operator": "In", "values": []any{}}}}, false, false},
		{"notin-empty-values", map[string]any{"matchExpressions": []any{map[string]any{"key": "app", "operator": "NotIn", "values": []any{}}}}, false, false},
		{"empty-selector", map[string]any{}, false, true},
	}
	for _, tc := range cases {
		got, ok := selectorMatchesSpec(tc.sel, labels)
		if got != tc.want || ok != tc.wantOK {
			t.Fatalf("%s got=(%v,%v) want=(%v,%v)", tc.name, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestEmptyLabelRequiresKey(t *testing.T) {
	selector := map[string]string{"role": ""}
	spec := map[string]any{"matchLabels": map[string]any{"role": ""}}
	for _, tc := range []struct {
		name   string
		labels map[string]string
		want   bool
	}{
		{"missing", nil, false},
		{"different key", map[string]string{"other": ""}, false},
		{"different value", map[string]string{"role": "web"}, false},
		{"present", map[string]string{"role": ""}, true},
		{"extra labels", map[string]string{"role": "", "app": "web"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := selectorMatches(selector, tc.labels); got != tc.want {
				t.Errorf("selectorMatches = %v, want %v", got, tc.want)
			}
			if got, ok := selectorMatchesSpec(spec, tc.labels); !ok || got != tc.want {
				t.Errorf("selectorMatchesSpec = (%v, %v), want (%v, true)", got, ok, tc.want)
			}
		})
	}
	other := map[string]string{"other": ""}
	if stringMapsEqual(selector, other) || overlapType(selector, other) != "non-subset-intersecting" {
		t.Fatal("distinct empty-valued keys can intersect but are neither equal nor subsets")
	}
	if selectorMatches(nil, selector) {
		t.Fatal("empty Service selector must not select pods")
	}
}
