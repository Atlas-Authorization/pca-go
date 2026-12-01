package pca

import "testing"

// The dimension a partial answer refines is the first one with that path.
func TestN7zRfAnswerPartialUsesTheFirstDimensionOfThePath(t *testing.T) {
	omega := ixRfKillOmega(
		map[string]any{"path": "x", "kind": "num", "lo": 0.0, "hi": 10.0, "cuts": []any{5.0}},
		map[string]any{"path": "x", "kind": "num", "lo": 0.0, "hi": 10.0, "cuts": []any{2.0, 4.0, 6.0, 8.0}})
	l := ixRfMk(omega, map[string]any{}, nil)
	q := map[string]any{"verb": "v", "cell": []any{0.0, 0.0}, "outcome": map[string]any{"verb": "v", "values": map[string]any{"x": 1.0}}}
	a := map[string]any{"path": "x", "cuts": []any{3.0}, "parts": []any{map[string]any{"lo": 0.0, "hi": 2.0, "y": 1.0}}}
	_, added, err := IntentAnswerPartial(l, q, a)
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 0 {
		t.Fatalf("no sub-cell of the first dimension lies in the questioned region: %v", added)
	}
}

// A labelled sub-cell whose observation cannot be placed (an out-of-space value) adds nothing, not a nil entry.
func TestN7zRfAnswerPartialSkipsUnplaceableObservations(t *testing.T) {
	l := ixRfMk(n7yRfTwoDimOmega(), map[string]any{}, nil)
	q := map[string]any{"verb": "v", "cell": []any{0.0, 0.0}, "outcome": map[string]any{"verb": "v", "values": map[string]any{"x": 2.0, "z": 5.0}}}
	a := map[string]any{"path": "x", "cuts": []any{3.0}, "parts": []any{map[string]any{"lo": 3.0, "hi": 5.0, "y": 1.0}}}
	_, added, err := IntentAnswerPartial(l, q, a)
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 0 {
		t.Fatalf("added %v", added)
	}
}
