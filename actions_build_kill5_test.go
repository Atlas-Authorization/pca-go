package pca

import "testing"

func TestM6xTypesTsNullValuesIsPlainString(t *testing.T) {
	if got := typesTs(map[string]any{"type": "string", "values": nil}); got != "string" {
		t.Fatalf("a null values member is no value list: %q", got)
	}
	if got := typesTs(map[string]any{"type": "string"}); got != "string" {
		t.Fatalf("no values member: %q", got)
	}
	if got := typesTs(map[string]any{"type": "string", "values": []any{"a", "b"}}); got != `"a" | "b"` {
		t.Fatalf("a value list is a union: %q", got)
	}
}
