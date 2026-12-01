package pca

import "testing"

func kill4AnlCapKinds(t *testing.T, cond map[string]any) int {
	t.Helper()
	policy := map[string]any{"predicates": []any{map[string]any{"verb": "a", "where": []any{cond}}}}
	observed := []any{kill3AnlLedger("a", "allowed", map[string]any{"n": 10.0})}
	res := anlSuggestNarrowing(policy, observed, map[string]any{"minSamples": 1.0})
	n := 0
	for _, f := range res["findings"].([]any) {
		if f.(map[string]any)["kind"] == "unreached-cap" {
			n++
		}
	}
	return n
}

// Only a numeric lte / lt cap on an action.params.* field is a cap the analyzer checks; every other condition is skipped.
func TestKill4AnalyzerNarrowingOnlyCapsAreChecked(t *testing.T) {
	for name, c := range map[string]struct {
		cond map[string]any
		want int
	}{
		"lte":              {map[string]any{"field": "action.params.n", "op": "lte", "value": 100.0}, 1},
		"lt":               {map[string]any{"field": "action.params.n", "op": "lt", "value": 100.0}, 1},
		"gt":               {map[string]any{"field": "action.params.n", "op": "gt", "value": 100.0}, 0},
		"numeric string":   {map[string]any{"field": "action.params.n", "op": "lte", "value": "100"}, 0},
		"other prefix":     {map[string]any{"field": "action.paramz.n", "op": "lte", "value": 100.0}, 0},
		"non-string field": {map[string]any{"field": 5.0, "op": "lte", "value": 100.0}, 0},
	} {
		if got := kill4AnlCapKinds(t, c.cond); got != c.want {
			t.Errorf("%s: %d unreached-cap findings, want %d", name, got, c.want)
		}
	}
}
