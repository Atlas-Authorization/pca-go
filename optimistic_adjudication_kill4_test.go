package pca

import (
	"math"
	"strings"
	"testing"
)

func p6xPanics(f func()) (panicked bool) {
	defer func() {
		if recover() != nil {
			panicked = true
		}
	}()
	f()
	return false
}

// The oracle is asked about the state the defender's own earlier steps lead to, and nothing else is touched.
func TestP6xOaGameOracleSeesTheDefenderPrefix(t *testing.T) {
	claim := map[string]any{"pcactn_digest": "D", "bond_ref": "B", "claimed_r": 0.1}
	var seen map[string]any
	oracle := func(input string, s map[string]any) map[string]any {
		seen = s
		return map[string]any{"input": input, "valid": true, "value": 0.9}
	}
	game := map[string]any{"pcactn_digest": "D", "bond_ref": "B", "steps": []any{"semanticDistance", "blastRadius"},
		"defender":   []any{map[string]any{"value": 0.1}, map[string]any{"value": 0.0}},
		"challenger": []any{map[string]any{"value": 0.1}, map[string]any{"value": 1.0}}}
	res := AdjudicateDisputeGame(claim, game, l5gGrant(), l5gSnap(0, 0.3, "read"), oracle, nil)
	if res["converged"] != true || res["contestedStep"] != jsNumber(1) || res["contestedInput"] != "blastRadius" {
		t.Fatalf("%v", res)
	}
	risk, _ := seen["risk"].(map[string]any)
	if jsF(risk["semanticDistance"]) != 0.1 || jsF(risk["blastRadius"]) != 0.3 {
		t.Fatalf("the oracle sees the defender's step 0 only: %v", risk)
	}
}

func TestP6xOaMargins(t *testing.T) {
	for name, c := range map[string]struct {
		v    any
		want float64
	}{"text": {"x", defaultRMargin}, "nil": {nil, defaultRMargin}, "negative": {-2.0, 0}, "positive": {0.25, 0.25}} {
		if got := oaMargin(c.v); got != c.want {
			t.Errorf("oaMargin %s = %v, want %v", name, got, c.want)
		}
	}
	nan, neg, pos := math.NaN(), -0.5, 0.3
	for name, c := range map[string]struct {
		p    *float64
		want float64
	}{"nil": {nil, defaultRMargin}, "nan": {&nan, defaultRMargin}, "negative": {&neg, 0}, "positive": {&pos, 0.3}} {
		if got := oaMarginPtr(c.p); got != c.want {
			t.Errorf("oaMarginPtr %s = %v, want %v", name, got, c.want)
		}
	}
}

func TestP6xOaReasons(t *testing.T) {
	if got := oaReasons(map[string]any{"reasons": []any{"a", "b"}}); got != "a; b" {
		t.Fatalf("%q", got)
	}
	for name, d := range map[string]map[string]any{"absent": {}, "empty": {"reasons": []any{}}, "blank": {"reasons": []any{""}}} {
		if got := oaReasons(d); got != "not compliant" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestP6xOaSubstituteNeedsAUsableClass(t *testing.T) {
	snap := map[string]any{}
	for name, class := range map[string]oaVal{"absent": {}, "absent with text": {"x", false}, "empty": {"", true}, "not text": {5.0, true}} {
		if !p6xPanics(func() { oaSubstitute(snap, "reversibility_class", oaVal{}, class) }) {
			t.Errorf("%s: a class resolution without a usable class must panic", name)
		}
	}
	if p6xPanics(func() { oaSubstitute(snap, "reversibility_class", oaVal{}, oaVal{"costly", true}) }) {
		t.Fatal("a real class substitutes")
	}
}

func TestP6xFreezeOpenSnapshotErrors(t *testing.T) {
	if _, err := FreezeOpenSnapshot(map[string]any{"x": math.NaN()}); err == nil || !strings.Contains(err.Error(), "unsupported value") {
		t.Fatalf("a snapshot JSON cannot carry: %v", err)
	}
	m, err := FreezeOpenSnapshot(map[string]any{"a": []any{1.0}})
	if err != nil || m == nil {
		t.Fatalf("%v %v", m, err)
	}
}

func TestP6xVerifyClaimDigestError(t *testing.T) {
	res := VerifyClaim(map[string]any{"pcactn_digest": "x"}, map[string]any{"n": math.NaN()}, "k", 1000, nil)
	if res["ok"] != false || !strings.HasPrefix(res["reason"].(string), "claim verification error: ") {
		t.Fatalf("%v", res)
	}
}
