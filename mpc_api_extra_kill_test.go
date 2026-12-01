package pca

import (
	"math/big"
	"testing"
)

func TestMpcApiExtraKillGenTriples(t *testing.T) {
	out, err := MpcGenTriples(3, 3, MpcFieldRandom(big.NewInt(5)))
	if err != nil || len(out) != 3 {
		t.Fatalf("want 3 triples, got %d err %v", len(out), err)
	}
	for i, tr := range out {
		if tr == nil || len(tr.A) != 3 {
			t.Fatalf("triple %d malformed", i)
		}
		a, _ := MpcReconstruct(tr.A)
		b, _ := MpcReconstruct(tr.B)
		c, _ := MpcReconstruct(tr.C)
		if MpcFMul(a, b).Cmp(c) != 0 {
			t.Fatalf("triple %d: c != a*b", i)
		}
	}
	zero, err := MpcGenTriples(0, 3, MpcFieldRandom(big.NewInt(5)))
	if err != nil || len(zero) != 0 {
		t.Fatalf("count 0 must give no triples, got %d err %v", len(zero), err)
	}
	bad, err := MpcGenTriples(2, 0, MpcFieldRandom(big.NewInt(5)))
	if err == nil || bad != nil {
		t.Fatalf("zero parties must fail closed, got %v %v", bad, err)
	}
}

func TestMpcApiExtraKillEcIsOnCurve(t *testing.T) {
	one, two, zero := big.NewInt(1), big.NewInt(2), big.NewInt(0)
	if !MpcEcIsOnCurve(zero, one, one, zero) || !MpcEcIsOnCurve(zero, two, two, zero) {
		t.Fatal("the identity (scaled or not) is on the curve")
	}
	if MpcEcIsOnCurve(nil, one, one, zero) || MpcEcIsOnCurve(zero, nil, one, zero) ||
		MpcEcIsOnCurve(zero, one, nil, zero) || MpcEcIsOnCurve(zero, one, one, nil) {
		t.Fatal("a nil coordinate is never on the curve")
	}
	if MpcEcIsOnCurve(zero, one, new(big.Int).Set(mpcEcQ), zero) {
		t.Fatal("Z = 0 mod q must be rejected")
	}
	if MpcEcIsOnCurve(zero, one, one, one) {
		t.Fatal("T Z != X Y must be rejected")
	}
	if MpcEcIsOnCurve(one, one, one, one) {
		t.Fatal("(1,1) is off the curve")
	}
}

func TestMpcApiExtraKillEvaluatePartyDefaultQ(t *testing.T) {
	// an empty input is denied: allow 0, t 3, risk 1 quantised over Q
	for _, tc := range []struct{ q, want int }{{0, MpcDefaultQ}, {-5, MpcDefaultQ}, {7, 7}, {1, 1}} {
		v := MpcEvaluateParty(MpcPartyPolicy{ID: "p", DecideInput: map[string]any{}}, tc.q)
		if v.Allow != 0 || v.T != 3 || v.RQuant != tc.want {
			t.Fatalf("Q=%d: got %+v want rQuant %d", tc.q, v, tc.want)
		}
	}
}
