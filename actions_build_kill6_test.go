package pca

import "testing"

// A def whose passthrough member canonicalizes badly (an int64 bound passes the integer check but has no canonical form)
// is a malformed pack, not a root mismatch.
func TestK3xPackDefThatCannotBeDigestedIsMalformed(t *testing.T) {
	d := l4Def()
	d["params"] = map[string]any{"n": map[string]any{"type": "integer", "min": int64(1)}}
	if e := validateDef(d); e != "" {
		t.Fatalf("fixture: %q", e)
	}
	got := ActionPackConsistencyError(map[string]any{"kind": actionPackKind, "v": jsNumber(1), "defs": []any{d}}, coreRegistry)
	if got != "malformed pack: canonicalize: unsupported type int64" {
		t.Fatalf("got %q", got)
	}
}
