package pca

import (
	"math"
	"testing"
)

// More mutation kills for optimistic_adjudication.go.

func TestN8xOaSameAbsentVersusNull(t *testing.T) {
	present := map[string]any{"k": nil}
	absent := map[string]any{}
	if oaSame(present, "k", absent, "k") || oaSame(absent, "k", present, "k") {
		t.Fatal("an absent member only equals an absent member")
	}
	if !oaSame(absent, "k", absent, "k") || !oaSame(present, "k", present, "k") {
		t.Fatal("equal members are the same")
	}
}

func TestN8xVerifyClaimNotCanonicalizable(t *testing.T) {
	signer, err := KeyPairFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pc, _ := l5gPC("reversible")
	claim, err := OpenOptimistic(pc, OpenOptimisticOptions{BondRef: "B", ClaimedR: 0.5}, signer)
	if err != nil {
		t.Fatal(err)
	}
	claim["extra"] = make(chan int)
	res := VerifyClaim(claim, pc, signer.Public, math.NaN(), nil)
	if res["ok"] != false || res["reason"] != "claim verification error: the claim is not canonicalizable" {
		t.Fatalf("%v", res)
	}
}

func TestN8xOaRMatchesBoundary(t *testing.T) {
	if !oaRMatches(0, 1e-9) {
		t.Fatal("a difference of exactly 1e-9 matches")
	}
	if oaRMatches(0, 2e-9) || oaRMatches(0, math.NaN()) || oaRMatches(0, "x") {
		t.Fatal("a larger difference, NaN or a non-number never matches")
	}
}

func TestN8xOaAssertionOf(t *testing.T) {
	if a, ok := oaAssertionOf("x"); ok || a.value.has || a.class.has {
		t.Fatalf("a non-object is not an assertion: %v %v", a, ok)
	}
	a, ok := oaAssertionOf(map[string]any{"value": 1.0, "class": "c"})
	if !ok || !a.value.has || a.value.v != 1.0 || !a.class.has || a.class.v != "c" {
		t.Fatalf("%v %v", a, ok)
	}
	if b, ok := oaAssertionOf(map[string]any{}); !ok || b.value.has || b.class.has {
		t.Fatalf("an empty object asserts nothing: %v %v", b, ok)
	}
}

func TestN8xOaAssertionEquals(t *testing.T) {
	v := func(x any) oaAssertion { return oaAssertion{value: oaVal{x, true}} }
	none := oaAssertion{}
	withClass := func(val oaVal, cls any, has bool) oaAssertion { return oaAssertion{value: val, class: oaVal{cls, has}} }
	negZero := math.Copysign(0, -1)
	for _, c := range []struct {
		name string
		a, b oaAssertion
		want bool
	}{
		{"both absent", none, none, true},
		{"value against absent", v(1.0), none, false},
		{"absent against value", none, v(1.0), false},
		{"equal numbers", v(1.0), v(1.0), true},
		{"different numbers", v(1.0), v(2.0), false},
		{"zero against negative zero", v(0.0), v(negZero), false},
		{"negative zero against itself", v(negZero), v(negZero), true},
		{"NaN against NaN", v(math.NaN()), v(math.NaN()), true},
		{"NaN against a number", v(math.NaN()), v(1.0), false},
		{"equal strings are not values", v("x"), v("x"), false},
		{"different strings", v("x"), v("y"), false},
		{"zero against a string", v(0.0), v("x"), false},
		{"a string against zero", v("x"), v(0.0), false},
		{"a string against nothing", v("x"), none, false},
		{"equal values, equal classes", withClass(oaVal{1.0, true}, "c", true), withClass(oaVal{1.0, true}, "c", true), true},
		{"equal values, different classes", withClass(oaVal{1.0, true}, "c", true), withClass(oaVal{1.0, true}, "d", true), false},
		{"equal values, class against none", withClass(oaVal{1.0, true}, "c", true), withClass(oaVal{1.0, true}, nil, false), false},
		{"none against class", withClass(oaVal{1.0, true}, nil, false), withClass(oaVal{1.0, true}, "c", true), false},
		{"different values, equal classes", withClass(oaVal{1.0, true}, "c", true), withClass(oaVal{2.0, true}, "c", true), false},
		{"absent values, equal classes", withClass(oaVal{}, "c", true), withClass(oaVal{}, "c", true), true},
		{"absent values, different classes", withClass(oaVal{}, "c", true), withClass(oaVal{}, "d", true), false},
	} {
		if got := c.a.equals(c.b); got != c.want {
			t.Fatalf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestN8xAdjudicateDisputeGameEarlyRefusals(t *testing.T) {
	claim := map[string]any{"pcactn_digest": "D", "bond_ref": "B", "claimed_r": 0.1}
	grant, snap := l5gGrant(), l5gSnap(0, 0, "read")
	oracle := func(input string, s map[string]any) map[string]any {
		return map[string]any{"input": "blastRadius", "valid": true, "value": 0.9}
	}
	g := l5gGame()
	g["steps"] = []any{"bogus"}
	l5gGameVerdict(t, AdjudicateDisputeGame(claim, g, grant, snap, oracle, nil), "unknown disputed input: bogus", "reversibility_class")
	g = l5gGame()
	g["steps"] = []any{1.0}
	l5gGameVerdict(t, AdjudicateDisputeGame(claim, g, grant, snap, oracle, nil), "unknown disputed input: 1", "reversibility_class")
	l5gGameVerdict(t, AdjudicateDisputeGame(claim, l5gGame(), grant, nil, oracle, nil), "no frozen open-time snapshot supplied; cannot adjudicate", "blastRadius")
	l5gGameVerdict(t, AdjudicateDisputeGame(claim, l5gGame(), grant, snap, nil, nil), "no objective oracle supplied", "blastRadius")
	g = l5gGame()
	g["pcactn_digest"] = "X"
	l5gGameVerdict(t, AdjudicateDisputeGame(claim, g, grant, snap, oracle, nil), "dispute game targets a different PCActn than the claim", "blastRadius")
}
