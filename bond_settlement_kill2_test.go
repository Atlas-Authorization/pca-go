package pca

import (
	"math"
	"testing"
)

// More mutation kills for bond_settlement.go.

func TestN8xBondSlashSplitPolicyBounds(t *testing.T) {
	if err := (SlashSplitPolicy{ChallengerBps: 10000, VictimBps: 0}).check(); err != nil {
		t.Fatalf("10000 is allowed: %v", err)
	}
	if err := (SlashSplitPolicy{ChallengerBps: 10001, VictimBps: 0}).check(); err == nil || err.Error() != "slash split: challengerBps must be an integer in [0,10000]" {
		t.Fatalf("challenger 10001: %v", err)
	}
	if err := (SlashSplitPolicy{ChallengerBps: 0, VictimBps: 10001}).check(); err == nil || err.Error() != "slash split: victimBps must be an integer in [0,10000]" {
		t.Fatalf("victim 10001: %v", err)
	}
}

func TestN8xBondMicrosTolerance(t *testing.T) {
	// 1e-9 scales to exactly 1e-3 micro-units: the tolerance is inclusive
	if m, ok := ToMicros(1e-9); m != 0 || !ok {
		t.Fatalf("an amount exactly at the tolerance: %d %v", m, ok)
	}
	// on the micro grid although the scaled value sits 0.06 above the nearest integer: the round trip decides
	x := 550881799.798817
	if got := QuantizeUp(x); got != x {
		t.Fatalf("an on-grid amount is unchanged: %v", got)
	}
}

func TestN8xBondUlpSubnormal(t *testing.T) {
	if got := bsUlpOf(math.SmallestNonzeroFloat64); got != math.SmallestNonzeroFloat64 {
		t.Fatalf("ulp of the smallest subnormal: %g", got)
	}
}

func TestN8xBondSlashSplitVictimCapped(t *testing.T) {
	a := 8125925060423.063
	ch := "ch"
	m, err := ComputeSlashSplit(a, SlashSplitPolicy{ChallengerBps: 5000, VictimBps: 5000}, &ch, "v", "t")
	if err != nil {
		t.Fatal(err)
	}
	c, v := jsF(m["challengerReward"]), jsF(m["victimCompensation"])
	if v != a-c || v != 4062962530211.5312 {
		t.Fatalf("the victim share is capped at what the challenger leaves: %v %v", c, v)
	}
}

func TestN8xBondDefaultPolicy(t *testing.T) {
	d := DefaultBondPolicy
	if d.Floor != 1 || d.K != 1 || d.MaxOpenClaims != 100 || !math.IsInf(d.MaxOpenAmount, 1) || d.Curve != nil {
		t.Fatalf("%+v", d)
	}
}

func TestN8xBondCurveGammaAndEqualTiers(t *testing.T) {
	for _, g := range []float64{1.1, 65} {
		v, err := bsCurve(&BondCurve{Kind: "power", Gamma: g}, 1, 5)
		if v != 0 || err == nil || err.Error() != "bondAmount: power curve gamma must be a multiple of 1/8 and at most 64" {
			t.Fatalf("gamma %v: %v %v", g, v, err)
		}
	}
	if v, err := bsCurve(&BondCurve{Kind: "piecewise", Tiers: []BondTier{{UpTo: 10, MarginalK: 1}, {UpTo: 20, MarginalK: 1}}}, 1, 15); err != nil || v != 15 {
		t.Fatalf("equal marginal rates are allowed: %v %v", v, err)
	}
}

func TestN8xBondAmountNegativeZeroExposure(t *testing.T) {
	negZero := math.Copysign(0, -1)
	got, err := BondAmount(BondPolicy{Floor: negZero, K: 1}, negZero)
	if err != nil || got != 0 || math.Signbit(got) {
		t.Fatalf("a zero exposure is +0: %v %v", got, err)
	}
}

func TestN8xBondPlannerGuardianWithoutPublic(t *testing.T) {
	if _, err := NewBondSettlementPlanner(BondPlannerOptions{Guardian: &KeyPair{}}); err == nil || err.Error() != "BondLedger: a guardian key is required" {
		t.Fatalf("%v", err)
	}
}

func TestN8xBondPlanOpenNeedsDepositor(t *testing.T) {
	p := l5gPlanner(t, BondPlannerOptions{})
	if _, err := p.PlanOpen(l5gView{}, "c1", 10, "", 0, 5, nil); err == nil || err.Error() != "openBond: depositor is required" {
		t.Fatalf("%v", err)
	}
}

func TestN8xBondSlashPlansNeedAnOpenBond(t *testing.T) {
	p := l5gPlanner(t, BondPlannerOptions{})
	q := SlashParams{ClaimID: "c1", Treasury: "T", Claim: map[string]any{"bond_ref": "c1"}, RevokedCapID: "cap"}
	v := l5gView{}
	for want, run := range map[string]func() error{
		"slashBond: no bond for c1":             func() error { _, e := p.PlanSlash(v, q, 5); return e },
		"slashBondOnRevocation: no bond for c1": func() error { _, e := p.PlanSlashOnRevocation(v, q, 5); return e },
		"slashBondOnDispute: no bond for c1":    func() error { _, e := p.PlanSlashOnDispute(v, q, 5); return e },
		"slashCounterBond: no counter-bond for c1": func() error { _, e := p.PlanSlashCounterBond(v, q, 5); return e },
	} {
		if err := run(); err == nil || err.Error() != want {
			t.Fatalf("%s: %v", want, err)
		}
	}
}

func TestN8xBondNegativePremiumNotCollected(t *testing.T) {
	pool, err := NewInsuranceCapitalPool(0)
	if err != nil {
		t.Fatal(err)
	}
	score := 0.9
	r, err := pool.CollectPremium(&score, 100, map[string]any{"baseRate": -0.01})
	if err != nil {
		t.Fatal(err)
	}
	if jsF(r["pricing"].(map[string]any)["premium"]) >= 0 || pool.PremiumsIn() != 0 {
		t.Fatalf("a negative premium is never collected: %v %v", r["pricing"], pool.PremiumsIn())
	}
}
