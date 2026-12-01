package pca

import (
	"math"
	"testing"
)

// A current def that cannot be digested aborts the sync with an error (the imported def is fine).
func TestP7xSyncUndigestableCurrentDefIsAnError(t *testing.T) {
	mk := func(bindings any) map[string]any {
		d := map[string]any{"kind": "action", "verb": "a.b", "title": "t", "effects": []any{"read"},
			"resource": map[string]any{"type": "t", "id": "i", "scope": "one"}, "params": map[string]any{}}
		if bindings != nil {
			d["bindings"] = bindings
		}
		return d
	}
	r, err := ActionSyncSource(ActionSyncArgs{Current: []any{mk(math.NaN())}, Imported: []any{mk(nil)}, SpecDigest: "s", Now: "n"})
	if err == nil || r != nil {
		t.Fatalf("want an error, got %v, %v", r, err)
	}
}
