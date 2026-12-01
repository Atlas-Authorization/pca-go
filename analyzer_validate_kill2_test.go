package pca

import "testing"

// A definition is named by its verb, else its id, else the empty string.
func TestN5xVerbShapesNameFallbacks(t *testing.T) {
	defs := []any{
		map[string]any{"verb": "v1", "id": "ignored", "params": map[string]any{}},
		map[string]any{"id": "i1", "params": map[string]any{}},
		map[string]any{"verb": "", "id": "i2", "params": map[string]any{}},
		map[string]any{"params": map[string]any{}},
		map[string]any{"verb": "", "params": map[string]any{}},
	}
	want := []string{"v1", "i1", "i2", "", ""}
	got := anlVerbShapes(defs)
	if len(got) != len(want) {
		t.Fatalf("got %d shapes", len(got))
	}
	for i, w := range want {
		if v := got[i].(map[string]any)["verb"]; v != w {
			t.Errorf("def %d: verb %#v, want %q", i, v, w)
		}
	}
}
