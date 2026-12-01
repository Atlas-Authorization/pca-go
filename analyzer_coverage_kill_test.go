package pca

import "testing"

func TestAnalyzerWitnessKillFalseTightenNotListed(t *testing.T) {
	model := map[string]any{
		"predicates": []any{map[string]any{"verb": "read", "resource": "*"}},
		"vetoes":     []any{},
		"tighten": []any{map[string]any{
			"id": "t1", "signal": "deny",
			"when": map[string]any{"field": "action.params.x", "op": "eq", "value": "b"},
		}},
		"meets": []any{}, "caveatSat": true,
	}
	action := map[string]any{"verb": "read", "resource": "doc", "params": map[string]any{"x": "a"}}
	w := AnalyzerWitnessOf(model, action)
	if w["decision"] != "allow" {
		t.Fatalf("decision: %v", w["decision"])
	}
	win := w["winner"].(map[string]any)
	if win["kind"] != "permit" || win["id"] != "permit[0]" {
		t.Fatalf("winner: %v", win)
	}
	if also := w["also"].([]any); len(also) != 0 {
		t.Fatalf("a tighten rule whose condition is false must not be listed: %v", also)
	}
}
