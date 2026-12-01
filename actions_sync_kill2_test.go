package pca

import (
	"strings"
	"testing"
)

func TestL4SyncStaleLockDigestIsChanged(t *testing.T) {
	def := func() any {
		return map[string]any{"kind": "action", "verb": "a.b", "title": "t", "effects": []any{"read"},
			"resource": map[string]any{"type": "t", "id": "i", "scope": "one"}, "params": map[string]any{}}
	}
	r, err := ActionSyncSource(ActionSyncArgs{Current: []any{def()}, Imported: []any{def()}, SpecDigest: "s", Now: "n",
		Lock: map[string]any{"ops": map[string]any{"a.b": "stale"}}})
	if err != nil {
		t.Fatal(err)
	}
	e := r["entries"].([]any)[0].(map[string]any)
	if e["change"] != "changed" {
		t.Fatalf("a def whose lock digest differs is changed, got %v", e["change"])
	}
}

func TestL4SyncTextNoReasonsHasNoColon(t *testing.T) {
	out := ActionSyncText(map[string]any{"entries": []any{map[string]any{"change": "changed", "verb": "a.b",
		"diff": map[string]any{"class": "widen", "reasons": []any{}}}}})
	if first := strings.Split(out, "\n")[0]; first != "changed   a.b  (widen)" {
		t.Fatalf("got %q", first)
	}
}
