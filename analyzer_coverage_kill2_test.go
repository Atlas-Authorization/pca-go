package pca

import "testing"

// A deny veto with no id wins with a null id (never an undefined marker), and the permit is still listed beside it.
func TestN6xWitnessVetoWithoutIDHasNullID(t *testing.T) {
	model := map[string]any{
		"predicates": []any{map[string]any{"verb": "read", "resource": "*"}},
		"vetoes": []any{map[string]any{"kind": "deny",
			"when": map[string]any{"field": "action.params.x", "op": "eq", "value": "a"}}},
		"tighten": []any{}, "meets": []any{}, "caveatSat": true,
	}
	action := map[string]any{"verb": "read", "resource": "doc", "params": map[string]any{"x": "a"}}
	w := AnalyzerWitnessOf(model, action)
	if w["decision"] != "deny" {
		t.Fatalf("decision: %v", w["decision"])
	}
	win := w["winner"].(map[string]any)
	if win["kind"] != "veto" || win["id"] != nil {
		t.Fatalf("winner: %#v", win)
	}
	also := w["also"].([]any)
	if len(also) != 2 || also[0] != "permit[0]" || also[1] != nil {
		t.Fatalf("also: %#v", also)
	}
}
