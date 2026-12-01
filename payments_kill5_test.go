package pca

import (
	"math"
	"strings"
	"testing"
)

// An auto outcome whose budget is not a safe integer is not an exact charge: it costs the risk cost, not the amount.
func TestK17xAuthorizeChargeInexactBudgetCostsRisk(t *testing.T) {
	m := payKill2Mandate(t, nil)
	g := m["grant"]
	frac := paySpreadObj(m)
	frac["budget"] = map[string]any{"B": jsNumber(0.5), "tau": jsNumber(1), "asOf": jsNumber(1)}
	dec := n1wAutoDecision(frac)
	out, err := AuthorizeCharge(frac, n1wCharge(m, jsNumber(100)), g, func(map[string]any) (map[string]any, error) { return dec, nil })
	if err != nil || out["outcome"] != "auto" {
		t.Fatalf("%v %v", out, err)
	}
	if b := jsF(out["budgetBefore"].(map[string]any)["B"]); b != 0.5 {
		t.Fatalf("precondition: the budget stays fractional: %v", b)
	}
	kappa := jsF(m["policy"].(map[string]any)["kappa"])
	want := kappa * 0.123
	if want <= 0 || math.Abs(want-100) < 1e-6 {
		t.Fatalf("precondition: the risk cost must differ from the amount: %v", want)
	}
	if got := jsF(out["cost"]); math.Abs(got-want) > 1e-9*want {
		t.Fatalf("an inexact charge costs the risk cost %v, got %v", want, got)
	}
	if after := jsF(out["budgetAfter"].(map[string]any)["B"]); after != 0.5 {
		t.Fatalf("an inexact charge leaves the decider's budget alone: %v", after)
	}
}

func TestK17xChargeToPCActnWithoutGrantIsRefused(t *testing.T) {
	m := payKill2Mandate(t, nil)
	ch := n1wCharge(m, jsNumber(100))
	bare := paySpreadObj(m)
	delete(bare, "grant")
	opts := map[string]any{"signerSecret": k12xSeed(), "counter": jsNumber(1), "now": jsNumber(1000), "aud": "x"}
	res, err := ChargeToPCActn(bare, ch, opts)
	if err == nil || res != nil || !strings.Contains(err.Error(), "chargeToPCActn: the mandate carries no grant") {
		t.Fatalf("%v %v", res, err)
	}
}

func TestK17xSharedTokenLimitsReadErrors(t *testing.T) {
	if out, err := SharedPaymentTokenLimits(nil, jsNumber(1)); err == nil || out != nil || !strings.Contains(err.Error(), "reading 'terms'") {
		t.Fatalf("a null mandate: %v %v", out, err)
	}
	noBudget := map[string]any{"terms": map[string]any{"autoApproveThreshold": jsNumber(10), "currency": "USD"}}
	if out, err := SharedPaymentTokenLimits(noBudget, jsNumber(1)); err == nil || out != nil || !strings.Contains(err.Error(), "reading 'B'") {
		t.Fatalf("a mandate without a budget names the read: %v %v", out, err)
	}
	badCur := map[string]any{"terms": map[string]any{"autoApproveThreshold": jsNumber(10), "currency": jsNumber(5)}, "budget": map[string]any{"B": jsNumber(100)}}
	if out, err := SharedPaymentTokenLimits(badCur, jsNumber(1)); err == nil || out != nil || !strings.Contains(err.Error(), "toLowerCase is not a function") {
		t.Fatalf("a non-string currency: %v %v", out, err)
	}
}
