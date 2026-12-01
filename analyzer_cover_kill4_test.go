package pca

import "testing"

// A policy with no clauses reports its four clause lists as empty arrays, never null.
func TestM3xCoverageEmptyListsAreNotNull(t *testing.T) {
	cov := anlCoverage(map[string]any{"predicates": []any{}, "caveats": []any{}, "vetoes": []any{}, "tighten": []any{}}, []any{}, nil)
	for _, k := range []string{"neverMatched", "neverDecisive", "untested", "unreachable"} {
		l, ok := cov[k].([]any)
		if !ok || l == nil || len(l) != 0 {
			t.Errorf("%s = %#v", k, cov[k])
		}
	}
}
