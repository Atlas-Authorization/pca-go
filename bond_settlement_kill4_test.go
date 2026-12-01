package pca

import (
	"math"
	"testing"
)

func TestP1xQuantizeUpLeavesNegativeAmountsAlone(t *testing.T) {
	for _, x := range []float64{-1.0000004, -0.0000004, 0, math.Inf(1), math.Inf(-1)} {
		if got := QuantizeUp(x); got != x {
			t.Errorf("QuantizeUp(%v) = %v", x, got)
		}
	}
	if !math.IsNaN(QuantizeUp(math.NaN())) {
		t.Error("NaN stays NaN")
	}
}

func TestP1xUlpOfTheLargestValueBelowAPowerOfTwo(t *testing.T) {
	x := math.Nextafter(math.Ldexp(1, 52), 0) // 2^52 - 0.5: its binary exponent is 51, though log2 rounds up to 52
	if got := bsUlpOf(x); got != 0.5 {
		t.Fatalf("ulp = %v", got)
	}
	if got := bsUlpOf(math.Ldexp(1, 52)); got != 1 {
		t.Fatalf("ulp of 2^52 = %v", got)
	}
}

func TestP1xBsPutLeavesAnAbsentMemberAbsent(t *testing.T) {
	dst := map[string]any{}
	bsPut(dst, "to", map[string]any{"other": 1.0}, "from")
	if _, has := dst["to"]; has {
		t.Fatalf("an absent member stays absent: %v", dst)
	}
	bsPut(dst, "to", map[string]any{"from": nil}, "from")
	if v, has := dst["to"]; !has || v != nil {
		t.Fatalf("a null member is copied: %v", dst)
	}
}

func TestP1xVerifySettlementRefusesAnUnknownAlgorithm(t *testing.T) {
	k := l5gKeys(t)
	sign := func(rec map[string]any) {
		c, ok := canonicalLenient(rec)
		if !ok {
			t.Fatal("fixture is not canonicalizable")
		}
		rec["sig"] = b64.EncodeToString(k.Sign(append([]byte(settlementDomain), c...)))
	}
	ok := map[string]any{"claimId": "c"}
	sign(ok)
	if !VerifySettlement(ok, k.Public) {
		t.Fatal("control: a correctly signed record is refused")
	}
	bogus := map[string]any{"claimId": "c", "alg": "no-such-suite"}
	sign(bogus)
	if VerifySettlement(bogus, k.Public) {
		t.Fatal("a record naming an unknown algorithm is refused, even with a valid Ed25519 signature")
	}
}

func TestP1xApplyBondMovesAllowsAZeroAmount(t *testing.T) {
	out, err := ApplyBondMoves(func(string) float64 { return 5 }, []BondMove{{"a", "credit", 0}})
	if err != nil || out["a"] != 5 {
		t.Fatalf("a zero amount is a valid move: %v %v", out, err)
	}
	if _, err := ApplyBondMoves(func(string) float64 { return 5 }, []BondMove{{"a", "credit", -1}}); err == nil {
		t.Fatal("a negative amount is refused")
	}
}

func TestP1xSlashPlanMovesFractionalAndZeroShares(t *testing.T) {
	p := l5gPlanner(t, BondPlannerOptions{})
	ch := "ch"
	split := SlashSplitPolicy{ChallengerBps: 5000, VictimBps: 2500}
	plan, err := p.slashPlan(1, "c1", 5, "ev", SlashParams{Treasury: "T", ChallengerAccount: &ch, SplitPolicy: &split})
	if err != nil {
		t.Fatal(err)
	}
	mv := l5gMoves(t, plan)
	if len(mv) != 4 || mv[1]["account"] != "ch" || jsF(mv[1]["amount"]) != 0.5 || mv[2]["account"] != CompensationPoolAccount || jsF(mv[2]["amount"]) != 0.25 || mv[3]["account"] != "T" || jsF(mv[3]["amount"]) != 0.25 {
		t.Fatalf("shares below one unit still move: %v", mv)
	}
	none := SlashSplitPolicy{ChallengerBps: 0, VictimBps: 10000}
	plan, err = p.slashPlan(100, "c1", 5, "ev", SlashParams{Treasury: "T", ChallengerAccount: &ch, SplitPolicy: &none})
	if err != nil {
		t.Fatal(err)
	}
	if mv = l5gMoves(t, plan); len(mv) != 2 || mv[1]["account"] != CompensationPoolAccount {
		t.Fatalf("a zero challenger reward moves nothing: %v", mv)
	}
}

func TestP1xSlashPlansNeedATreasury(t *testing.T) {
	p := l5gPlanner(t, BondPlannerOptions{})
	view := l5gView{bonds: l5gOpenBond("c1", 100)}
	q := SlashParams{ClaimID: "c1"}
	if _, err := p.PlanSlashOnDispute(view, q, 5); err == nil || err.Error() != "slashBondOnDispute: treasury is required" {
		t.Errorf("dispute: %v", err)
	}
	if _, err := p.PlanSlashCounterBond(view, q, 5); err == nil || err.Error() != "slashCounterBond: treasury is required" {
		t.Errorf("counter-bond: %v", err)
	}
}
