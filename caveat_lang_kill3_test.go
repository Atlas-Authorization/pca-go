package pca

import (
	"fmt"
	"testing"
)

// A hop beyond N is never consulted: the fallback is the last real hop.
func TestP5xBoundCaveatsNeverReadsPastTheLastHop(t *testing.T) {
	view := ChainView{
		N:     2,
		Leaf:  map[string]any{"caveats": []any{map[string]any{"type": "x"}}},
		Hash:  func(i int) (string, error) { return fmt.Sprintf("h%d", i), nil },
		Count: func(i int) int { return map[bool]int{true: 5, false: 0}[i == 2] },
	}
	out, ok := BoundCaveats(nil, view)
	if !ok || len(out) != 1 || out[0].Hop != 1 || out[0].CapHash != "h1" {
		t.Fatalf("%+v %v", out, ok)
	}
}

func TestP5xDischargeRequestsSkipsEverythingButValidNeedsDischarge(t *testing.T) {
	good := map[string]any{"type": "needs_discharge", "id": "a", "issuer": "i", "issuer_class": "human", "bind": "chain_hop", "ttl_ms": jsNumber(1), "require": []any{}}
	if e := NeedsDischargeError(good); e != "" {
		t.Fatalf("precondition: the caveat must be valid, got %q", e)
	}
	invalid := map[string]any{"type": "needs_discharge", "id": "a"}
	view := ChainView{
		N:     1,
		Leaf:  map[string]any{"caveats": []any{"not an object", map[string]any{"type": "max_spend"}, invalid, good}},
		Hash:  func(int) (string, error) { return "H", nil },
		Count: func(int) int { return 4 },
	}
	rs := DischargeRequests(nil, view, "")
	if len(rs) != 1 || rs[0]["caveat_id"] != "a" || rs[0]["cap_hash"] != "H" {
		t.Fatalf("%v", rs)
	}
}
