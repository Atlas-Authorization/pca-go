package pca

import (
	"strings"
	"testing"
)

func TestK7xAppendSettlementKeepsGivenSalt(t *testing.T) {
	rec := map[string]any{"claimId": "c"}
	a, err := AppendSettlement(l5gLog{}, rec, "given-salt")
	if err != nil || a.Salt != "given-salt" {
		t.Fatalf("a given salt is kept: %+v %v", a, err)
	}
	b, err := AppendSettlement(l5gLog{}, rec, "given-salt")
	if err != nil || b.Commit != a.Commit {
		t.Fatalf("the same salt gives the same commitment: %+v %v", b, err)
	}
}

func TestK7xBondCurveZeroMarginalRate(t *testing.T) {
	v, err := bsCurve(&BondCurve{Kind: "piecewise", Tiers: []BondTier{{UpTo: 10, MarginalK: 0}}}, 1, 5)
	if err != nil || v != 0 {
		t.Fatalf("a zero marginal rate is allowed: %v %v", v, err)
	}
}

func TestK7xBondAmountCurveErrorIsZero(t *testing.T) {
	p := DefaultBondPolicy
	p.Curve = &BondCurve{Kind: "power", Gamma: 0.5}
	v, err := BondAmount(p, 5)
	if v != 0 || err == nil {
		t.Fatalf("a failing curve gives no amount: %v %v", v, err)
	}
}

func TestK7xPlanSlashRefusesUnverifiedFraudForEmptyClaimID(t *testing.T) {
	p := l5gPlanner(t, BondPlannerOptions{})
	view := l5gView{bonds: l5gOpenBond("", 100)}
	claim := map[string]any{"bond_ref": "", "pcactn_digest": "d"}
	_, err := p.PlanSlash(view, SlashParams{ClaimID: "", Treasury: "T", Claim: claim}, 5)
	if err == nil || !strings.HasPrefix(err.Error(), "slashBond: refused, no verified fraud verdict slashing ") {
		t.Fatalf("an unverified fraud proof is refused whatever the bond id: %v", err)
	}
}

func TestK7xBsQuoteDoesNotEscapeHTML(t *testing.T) {
	if got := bsQuote("<a&b>"); got != `"<a&b>"` {
		t.Fatalf("got %s", got)
	}
}
