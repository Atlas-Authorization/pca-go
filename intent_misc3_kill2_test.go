package pca

import "testing"

func TestL4IntentLiftedCellInsideTheSpace(t *testing.T) {
	omega := map[string]any{"verbs": []any{map[string]any{"verb": "a", "dims": []any{}}}}
	vs, cell, ok := IntentLiftedCell(omega, map[string]any{"verb": "a"})
	if !ok || vs == nil || vs["verb"] != "a" || cell == nil || len(cell) != 0 {
		t.Fatalf("got %v %v %v", vs, cell, ok)
	}
}

func TestL4IntentMintDeltaWithoutNewCellsMintsNothing(t *testing.T) {
	l, err := NewIntentLearner(map[string]any{"verbs": []any{}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	grant, salt, cells, ok, err := IntentMintDelta(l, l, SessionGrantInput{}, nil)
	if err != nil || grant != nil || salt != "" || cells != 0 || ok {
		t.Fatalf("got %v %q %d %v %v", grant, salt, cells, ok, err)
	}
}
