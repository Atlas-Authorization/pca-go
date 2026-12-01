package pca

import "testing"

// Two outcomes of an unranked class tie; the first stays, a later equal rank never replaces it.
func TestM3xIxVerbReversibilityTieKeepsTheFirst(t *testing.T) {
	m := map[string]any{"a": "x1", "b": "x2"}
	if got := ixVerbReversibility(n7yIxRevByParam("string", []any{"a", "b"}, m)); got != "x1" {
		t.Fatalf("got %q", got)
	}
}

// A silent integer parameter with exactly one numeric default gets a pinned default; a non-numeric one does not count as a number.
func TestM3xIxDeriveOmegaDefaultCountsOnlyNumbers(t *testing.T) {
	o := map[string]any{
		"schema": map[string]any{"verbs": []any{map[string]any{"verb": "v", "kind": "write", "params": map[string]any{
			"action.params.n": map[string]any{"type": "integer", "sensitivity": "material", "semantic": "x.y"}}}}},
		"policies":  []any{},
		"confirmed": map[string]any{"action.params.n": []any{3.0, "x"}},
	}
	ds := ixL(ixDeriveOmegaFromSchema(o)["defaults"])
	if len(ds) != 1 {
		t.Fatalf("defaults %v", ds)
	}
	d := ixM(ds[0])
	if d["verb"] != "v" || d["path"] != "action.params.n" || d["min"] != 3.0 || d["max"] != 3.0 {
		t.Fatalf("default %v", d)
	}
}
