package pca

import (
	"fmt"
	"testing"
)

func TestN7xPassDetailLeafOfASingleHopChain(t *testing.T) {
	holder := "abcdefghijklmnopqrstuvwxyz0123456789"
	p := map[string]any{"cap_chain": []any{map[string]any{"holder": holder}}}
	want := fmt.Sprintf("leaf holder %s signature valid (suite ed25519)", xpShort(holder))
	if got := xpPassDetail("leaf_signature", p); got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestN7xFailedCaveatTypesSkipsBlankPieces(t *testing.T) {
	got := xpFailedCaveatTypes([]any{"caveat(s) not satisfied: a, ,b"})
	if len(got) != 2 || !got["a"] || !got["b"] || got[""] {
		t.Fatalf("%v", got)
	}
}

func TestN7xEvalCaveatSeesTheActionParams(t *testing.T) {
	cv := g14tsCaveat(t, "t", map[string]any{"props": map[string]any{"x": map[string]any{"type": "string", "const": "v"}}})
	ctx := func(x string) map[string]any {
		return map[string]any{"action": map[string]any{"verb": "t", "params": map[string]any{"x": x}}}
	}
	if !xpEvalCaveat(cv, map[string]any{}, ctx("v")) {
		t.Fatal("the matching argument is admitted")
	}
	if xpEvalCaveat(cv, map[string]any{}, ctx("bad")) {
		t.Fatal("a differing argument is refused")
	}
}
