package pca

import (
	"strings"
	"testing"
)

func TestN2zAp2BudgetReadsCurrencyAndBounds(t *testing.T) {
	if sdk, major, err := Ap2BudgetReads(1.0, "ab"); err == nil || sdk != 0 || major != 0 {
		t.Fatalf("bad currency: %v %v %v", sdk, major, err)
	}
	if sdk, major, err := Ap2BudgetReads("x", "USD"); err == nil || sdk != 0 || major != 0 || !strings.Contains(err.Error(), "budget.max must be a finite non-negative number") {
		t.Fatalf("bad max: %v %v %v", sdk, major, err)
	}
	// zero and values under one are valid budgets
	if sdk, major, err := Ap2BudgetReads(0.5, "USD"); err != nil || sdk != 50 || major != 50 {
		t.Fatalf("0.5: %v %v %v", sdk, major, err)
	}
	if sdk, major, err := Ap2BudgetReads(0.0, "USD"); err != nil || sdk != 0 || major != 0 {
		t.Fatalf("0: %v %v %v", sdk, major, err)
	}
}

func TestN2zAp2OpenPaymentMandateRefusesAMandateWithoutGrant(t *testing.T) {
	exp := 1.0
	mandate := map[string]any{"terms": map[string]any{"currency": "USD", "perTransactionCap": 100.0, "cumulativeCap": 1000.0, "merchants": []any{}}}
	s, err := Ap2OpenPaymentMandateFromPca(mandate, Ap2FromTermsOptions{Exp: &exp}, "ref")
	if err == nil || s != "" || !strings.Contains(err.Error(), "\"undefined\" is not valid JSON") {
		t.Fatalf("%q %v", s, err)
	}
}

func TestN2zAp2BindingRefusesAnUnserializableCosign(t *testing.T) {
	m := killFixClosedMandate(t)
	in := killBindInput(m)
	in.Cosign = func(map[string]any) any { return func() {} }
	out, err := Ap2BuildPcaPaymentBinding(in)
	if err == nil || out != nil {
		t.Fatalf("want an error, got %v %v", out, err)
	}
}
