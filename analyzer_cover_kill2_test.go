package pca

import "testing"

func l4Contradiction() []any {
	return []any{
		map[string]any{"field": "action.params.n", "op": "gte", "value": 100.0},
		map[string]any{"field": "action.params.n", "op": "lte", "value": 10.0},
	}
}

func TestL4CoverageUnreachableVetoIsNotReachable(t *testing.T) {
	cov := anlCoverage(map[string]any{
		"predicates": []any{map[string]any{"verb": "y"}},
		"vetoes":     []any{map[string]any{"id": "v1", "when": map[string]any{"verb": "x", "where": l4Contradiction()}}},
	}, []any{}, nil)
	cl := cov["clauses"].([]any)
	if len(cl) != 2 || cl[0].(map[string]any)["reachable"] != true || cl[1].(map[string]any)["reachable"] != false {
		t.Fatalf("clauses: %v", cl)
	}
}

func TestL4CoverageBoundariesSeeThroughNotAndVetoOver(t *testing.T) {
	cov := anlCoverage(map[string]any{
		"predicates": []any{map[string]any{"verb": "x", "where": []any{map[string]any{"not": map[string]any{"field": "action.params.n", "op": "gt", "value": 5.0}}}}},
		"vetoes":     []any{map[string]any{"id": "v1", "when": map[string]any{"verb": "x"}, "over": map[string]any{"path": "amt", "threshold": 50.0}}},
	}, []any{}, nil)
	got := map[string]bool{}
	for _, b := range cov["boundaries"].([]any) {
		got[b.(map[string]any)["path"].(string)] = true
	}
	if !got["action.params.n"] || !got["amt"] {
		t.Fatalf("boundaries: %v", cov["boundaries"])
	}
}
