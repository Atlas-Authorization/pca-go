package pca

import (
	"math"
	"strings"
	"testing"
)

func TestKill3Ap2BudgetMaxNudgeAndErrors(t *testing.T) {
	// 29 / 100 is 0.29, and 0.29 * 100 is 28.999999999999996: the value is nudged up so the SDK read is exactly 29.
	d, err := Ap2BudgetMax(29.0, "USD")
	if err != nil || !(d > 0.29) {
		t.Fatalf("%v %v", d, err)
	}
	if sdk, _, err := Ap2BudgetReads(d, "USD"); err != nil || sdk != 29 {
		t.Fatalf("sdk read %v %v", sdk, err)
	}
	if v, err := Ap2BudgetMax(-1.0, "USD"); err == nil || v != 0 {
		t.Fatalf("%v %v", v, err)
	}
}

func TestKill3Ap2BudgetReadsRefusals(t *testing.T) {
	for name, v := range map[string]any{"string": "x", "nan": math.NaN(), "inf": math.Inf(1), "neg": -1.0} {
		if _, _, err := Ap2BudgetReads(v, "USD"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestKill3Ap2MerchantsForFirstMatchWins(t *testing.T) {
	terms := map[string]any{"merchants": []any{"a"}}
	list := []any{map[string]any{"id": "a", "name": "first"}, map[string]any{"id": "a", "name": "second"}}
	out, err := ap2MerchantsFor(terms, list)
	if err != nil || len(out) != 1 || ap2Get(out[0], "name") != "first" {
		t.Fatalf("%v %v", out, err)
	}
}

func TestKill3Ap2ConstraintsOmitAbsentMaxTransactions(t *testing.T) {
	terms := map[string]any{"currency": "USD", "perTransactionCap": 100.0, "cumulativeCap": 1000.0, "merchants": []any{}}
	cs, err := Ap2PaymentConstraintsFromTerms(terms, nil, "ref")
	if err != nil || len(cs) != 5 {
		t.Fatalf("%v %v", cs, err)
	}
	rec := cs[4].(map[string]any)
	if _, has := rec["max_occurrences"]; has {
		t.Fatalf("%v", rec)
	}
	terms["maxTransactionsPerPeriod"] = 3.0
	cs, err = Ap2PaymentConstraintsFromTerms(terms, nil, "ref")
	if err != nil || cs[4].(map[string]any)["max_occurrences"] != 3.0 {
		t.Fatalf("%v %v", cs, err)
	}
}

func TestKill3Ap2OpenMandateRefusalsReturnEmpty(t *testing.T) {
	exp := 1.0
	mandate := map[string]any{"grant": map[string]any{}, "terms": map[string]any{"currency": "USD"}}
	s, err := Ap2OpenPaymentMandateFromPca(mandate, Ap2FromTermsOptions{}, "ref")
	if err == nil || s != "" || !strings.Contains(err.Error(), "exp is required") {
		t.Fatalf("payment expiry: %q %v", s, err)
	}
	s, err = Ap2OpenPaymentMandateFromPca(mandate, Ap2FromTermsOptions{Exp: &exp}, "ref")
	if err == nil || s != "" || !strings.Contains(err.Error(), "perTransactionCap") {
		t.Fatalf("payment constraints: %q %v", s, err)
	}
	s, err = Ap2OpenCheckoutMandateFromPca(mandate, Ap2FromTermsOptions{}, nil)
	if err == nil || s != "" || !strings.Contains(err.Error(), "exp is required") {
		t.Fatalf("checkout expiry: %q %v", s, err)
	}
	s, err = Ap2OpenCheckoutMandateFromPca(mandate, Ap2FromTermsOptions{Exp: &exp}, nil)
	if err == nil || s != "" || !strings.Contains(err.Error(), "reading 'map'") {
		t.Fatalf("checkout merchants: %q %v", s, err)
	}
}
