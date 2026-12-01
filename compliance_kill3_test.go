package pca

import (
	"math"
	"testing"
)

// compliance.go cmpLenInt: a number is truncated, anything else is zero.
func TestN1xCmpLenInt(t *testing.T) {
	if cmpLenInt(3.0) != 3 || cmpLenInt("x") != 0 || cmpLenInt(nil) != 0 {
		t.Fatalf("%d %d %d", cmpLenInt(3.0), cmpLenInt("x"), cmpLenInt(nil))
	}
}

// compliance.go cmpSet: equal values collapse, distinct values (strings, numbers, NaN, objects) stay apart.
func TestN1xCmpSetDistinctness(t *testing.T) {
	var s cmpSet
	for _, v := range []any{"a", "b", "a", 1.0, 1.0, 2.0, math.NaN(), math.NaN(), nil, true, false, true} {
		s.add(v)
	}
	// a, b, 1, 2, NaN, null, true, false
	if len(s.keys) != 8 {
		t.Fatalf("%d keys: %v", len(s.keys), s.keys)
	}
	var o cmpSet
	o.add(map[string]any{})
	o.add(map[string]any{})
	if len(o.keys) != 2 {
		t.Fatalf("each object is its own key: %v", o.keys)
	}
}

// compliance.go cmpPretty: an undefined array element prints as null.
func TestN1xCmpPrettyUndefinedElement(t *testing.T) {
	if got := cmpPretty([]any{xpUndef, "a"}, ""); got != "[\n  null,\n  \"a\"\n]" {
		t.Fatalf("%q", got)
	}
}

// compliance.go ComplianceDelegationHops: a hop's scope is the caveats it added over its parent.
func TestN1xDelegationHopsAddedCaveats(t *testing.T) {
	root := map[string]any{"issuer": "I", "holder": "H", "caveats": []any{map[string]any{"type": "x"}}}
	child := map[string]any{"issuer": "H", "holder": "G", "caveats": []any{map[string]any{"type": "x"}, map[string]any{"type": "y"}}}
	hops := ComplianceDelegationHops([]any{root, child})
	if len(hops) != 2 {
		t.Fatalf("%v", hops)
	}
	scope, _ := hops[1].(map[string]any)["scope"].([]any)
	if len(scope) != 1 || scope[0] != "y" {
		t.Fatalf("scope %v", scope)
	}
}

// compliance.go cmpSafeDigest: a value that cannot be canonicalized has no digest.
func TestN1xCmpSafeDigestUncanonical(t *testing.T) {
	if got := cmpSafeDigest("\xed\xa0\x80"); got != "(undigestible)" {
		t.Fatalf("%q", got)
	}
}
