package pca

import "testing"

func n7zOmegaErr(t *testing.T, name string, v any) {
	t.Helper()
	if om, err := WalletOmegaFromJSON(v); err == nil || om != nil || err.Error() != "wallet omega: malformed outcome space" {
		t.Errorf("%s: %v %v", name, om, err)
	}
}

func TestN7zWalletOmegaFromJSONRefusals(t *testing.T) {
	verb := func(m map[string]any) map[string]any {
		out := map[string]any{"verb": "v", "weight": 1.0, "dims": []any{}}
		for k, v := range m {
			out[k] = v
		}
		return map[string]any{"verbs": []any{out}}
	}
	n7zOmegaErr(t, "verbs not a list", map[string]any{"verbs": "x"})
	n7zOmegaErr(t, "no verbs", map[string]any{})
	n7zOmegaErr(t, "no weight", map[string]any{"verbs": []any{map[string]any{"verb": "v", "dims": []any{}}}})
	n7zOmegaErr(t, "num without lo", verb(map[string]any{"dims": []any{map[string]any{"kind": "num", "path": "x", "hi": 10.0, "cuts": []any{}}}}))
	n7zOmegaErr(t, "num without hi", verb(map[string]any{"dims": []any{map[string]any{"kind": "num", "path": "x", "lo": 0.0, "cuts": []any{}}}}))
	n7zOmegaErr(t, "num without cuts", verb(map[string]any{"dims": []any{map[string]any{"kind": "num", "path": "x", "lo": 0.0, "hi": 10.0}}}))
	n7zOmegaErr(t, "a cut that is not a number", verb(map[string]any{"dims": []any{map[string]any{"kind": "num", "path": "x", "lo": 0.0, "hi": 10.0, "cuts": []any{"a"}}}}))
	n7zOmegaErr(t, "a cat value that is not an object", verb(map[string]any{"dims": []any{map[string]any{"kind": "cat", "path": "x", "values": []any{"a"}}}}))
	if om, err := WalletOmegaFromJSON(verb(map[string]any{"dims": []any{map[string]any{"kind": "num", "path": "x", "lo": 0.0, "hi": 10.0, "cuts": []any{5.0}}}})); err != nil || len(om.Verbs) != 1 {
		t.Errorf("control: %v %v", om, err)
	}
}

func TestN7zWalletNumCellsSkipsOutOfRangeCuts(t *testing.T) {
	d := &WalletDim{Kind: "num", Lo: 0, Hi: 10, Cuts: []float64{20, 5}}
	got := WalletNumCells(d)
	want := []WalletCellRange{{0, 4}, {5, 5}, {6, 10}}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%v", got)
		}
	}
	got = WalletNumCells(&WalletDim{Kind: "num", Lo: 0, Hi: 10, Cuts: []float64{0}})
	if len(got) != 2 || got[0] != (WalletCellRange{0, 0}) || got[1] != (WalletCellRange{1, 10}) {
		t.Fatalf("a cut at the lower bound leaves no empty cell: %v", got)
	}
}

func TestN7zWalletCatCellOfDefaults(t *testing.T) {
	d := &WalletDim{Kind: "cat", Values: []WalletOmegaValue{{Kind: "exact", Value: "a"}, {Kind: "other"}}}
	if got := walletCatCellOf(d, "zzz"); got != 1 {
		t.Errorf("no match falls to the other cell: %d", got)
	}
	d2 := &WalletDim{Kind: "cat", Values: []WalletOmegaValue{{Kind: "exact", Value: "a"}}}
	if got := walletCatCellOf(d2, "b"); got != -1 {
		t.Errorf("no match and no other cell: %d", got)
	}
	d3 := &WalletDim{Kind: "cat", Values: []WalletOmegaValue{{Kind: "prefix", Value: ""}, {Kind: "other"}}}
	if got := walletCatCellOf(d3, "zzz"); got != 0 {
		t.Errorf("an empty prefix matches everything: %d", got)
	}
}

// The representative of the "other" cell must not collide with an exact value spelled "other".
func TestN7zWalletCatRepAvoidsCollisions(t *testing.T) {
	d := &WalletDim{Kind: "cat", Values: []WalletOmegaValue{{Kind: "exact", Value: "other"}, {Kind: "other"}}}
	if got := walletCatRep(d, 1); got != "other1" {
		t.Fatalf("%q", got)
	}
}

func TestN7zWalletFirstMoment(t *testing.T) {
	d := &WalletDim{Kind: "num", Lo: 0, Hi: 100}
	if got := walletFirstMoment(d, 2, 5); got != 14 {
		t.Errorf("sum of 2..5: %v", got)
	}
	if got := walletFirstMoment(d, 5, 2); got != 0 {
		t.Errorf("empty: %v", got)
	}
	if got := walletIntervalMeanX(d, 2, 5, 9); got != 0 {
		t.Errorf("a cell that starts past the interval has no mean: %v", got)
	}
}

func TestN7zWalletDefaultHarmClampsNegativeAmounts(t *testing.T) {
	amount := &WalletDim{Kind: "num", Path: "amount"}
	if got := WalletDefaultHarm.Dim(amount, -50.0); got != 1 {
		t.Errorf("negative amount: %v", got)
	}
	if got := WalletDefaultHarm.Dim(amount, 0.0); got != 1 {
		t.Errorf("zero amount: %v", got)
	}
}

func TestN7zWalletPointWeight(t *testing.T) {
	if got := walletPointWeight(&WalletDim{Kind: "num", Dist: "loguniform", Lo: 0}, 3); got != 0.25 {
		t.Errorf("loguniform: %v", got)
	}
	if got := walletPointWeight(&WalletDim{Kind: "num", Lo: 0}, 3); got != 1 {
		t.Errorf("uniform: %v", got)
	}
}

func TestN7zCpBinomialCdfLowestTerm(t *testing.T) {
	lf := cpLogFactorials(5)
	if got := cpBinomialCdf(0, 5, 0.5, lf); got < 0.03124 || got > 0.03126 {
		t.Errorf("P(X=0) = 1/32: %v", got)
	}
	if got := cpBinomialCdf(-1, 5, 0.5, lf); got != 0 {
		t.Errorf("below zero: %v", got)
	}
}

// The bracket search restarts its step after the upward phase and doubles it on each downward step.
func TestN7zCpCertifyBracketDownwardSteps(t *testing.T) {
	if hi, err := cpCertifyBracket(0, func(a int64) bool { return a < 1000 }); err != nil || hi != 1024 {
		t.Errorf("threshold 1000: %d %v", hi, err)
	}
	if _, err := cpCertifyBracket(257, func(int64) bool { return false }); err == nil || err.Error() != "clopperPearsonUpper: unreachable (cdfRec(0) = 1)" {
		t.Errorf("a bracket whose lower end reaches 0 through a step of 1: %v", err)
	}
}

func TestN7zClopperPearsonAlphaRefusalReturnsZero(t *testing.T) {
	for _, a := range []float64{0, 1, -0.5, 2} {
		if v, err := ClopperPearsonUpper(1, 5, a); err == nil || v != 0 || err.Error() != "clopperPearsonUpper: alpha must be in (0, 1)" {
			t.Errorf("alpha %v: %v %v", a, v, err)
		}
	}
}
