package pca

import (
	"math"
	"testing"
)

// An imported def that cannot be digested aborts the sync with an error, even when no current def exists.
func TestN6xSyncUndigestableImportedDefIsAnError(t *testing.T) {
	def := map[string]any{"kind": "action", "verb": "a.b", "title": "t", "effects": []any{"read"},
		"resource": map[string]any{"type": "t", "id": "i", "scope": "one"}, "params": map[string]any{},
		"bindings": math.NaN()}
	r, err := ActionSyncSource(ActionSyncArgs{Imported: []any{def}, SpecDigest: "s", Now: "n"})
	if err == nil || r != nil {
		t.Fatalf("want an error, got %v, %v", r, err)
	}
}
