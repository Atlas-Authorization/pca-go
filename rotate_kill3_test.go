package pca

import (
	"strings"
	"testing"
)

func TestM4xRotHopsRefusesEachMalformedCapability(t *testing.T) {
	good := func() map[string]any {
		return map[string]any{"id": "c", "issuer": "i", "holder": "h", "caveats": []any{}}
	}
	if hops, err := rotHops([]any{good()}, "ctx"); err != nil || len(hops) != 1 {
		t.Fatalf("a well-formed capability: %v %v", hops, err)
	}
	mut := func(f func(m map[string]any)) any {
		m := good()
		f(m)
		return m
	}
	for label, h := range map[string]any{
		"not an object":    "x",
		"empty id":         mut(func(m map[string]any) { m["id"] = "" }),
		"id not a string":  mut(func(m map[string]any) { m["id"] = 5 }),
		"no issuer":        mut(func(m map[string]any) { delete(m, "issuer") }),
		"no holder":        mut(func(m map[string]any) { m["holder"] = 5 }),
		"caveats not list": mut(func(m map[string]any) { m["caveats"] = "x" }),
	} {
		if hops, err := rotHops([]any{h}, "ctx"); err == nil || hops != nil || !strings.Contains(err.Error(), "ctx: malformed capability at index 0") {
			t.Errorf("%s: %v %v", label, hops, err)
		}
	}
}

func TestM4xRotationRefusesAChildWithFewerCaveatsThanItsParent(t *testing.T) {
	a, b, c := rotKillKeys(t)
	nk, err := KeyPairFromSeed(fill(32, 4))
	if err != nil {
		t.Fatal(err)
	}
	parent := map[string]any{"id": "p", "issuer": c.Public, "holder": a.Public, "caveats": []any{"one"}}
	leaf := map[string]any{"id": "l", "issuer": a.Public, "holder": b.Public, "caveats": []any{}}
	const want = "malformed chain: a child carries fewer caveats than its parent (not an attenuation)"
	if r, err := RotateAgentKey([]any{parent, leaf}, a, nk, RotateOptions{}); err == nil || r != nil || err.Error() != want {
		t.Fatalf("agent key: %v %v", r, err)
	}
	if r, err := RevokeAndReissueSubtree([]any{parent, leaf}, b.Public, nk, a, RotateOptions{}); err == nil || r != nil || err.Error() != want {
		t.Fatalf("subtree: %v %v", r, err)
	}
}

func TestM4xApplyRotationRefusesAnUnserialisableReissuedChain(t *testing.T) {
	out, err := ApplyRotation(nil, map[string]any{"capIds": []any{"x"}}, make(chan int))
	if err == nil || out != nil {
		t.Fatalf("%v %v", out, err)
	}
}
