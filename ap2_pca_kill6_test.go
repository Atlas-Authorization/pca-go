package pca

import (
	"strings"
	"testing"
)

// Caps with no exact AP2 budget.max (the reference's own vectors): the SDK read differs (JPY), the major-unit read exceeds (USD, KWD).
func TestK3xAp2BudgetMaxRefusesAnInexactCap(t *testing.T) {
	for _, c := range []struct {
		cap float64
		cur string
	}{{7052058671673818, "JPY"}, {4313814379151066, "USD"}, {4500449875289640, "KWD"}} {
		v, err := Ap2BudgetMax(c.cap, c.cur)
		if err == nil || v != 0 || !strings.Contains(err.Error(), c.cur+" has no exact AP2 budget.max representation") {
			t.Errorf("%v %s: %v %v", c.cap, c.cur, v, err)
		}
	}
}

func TestK3xAp2OpenExpiryBeyondPeriodEndIsZero(t *testing.T) {
	exp := 6000.0
	v, err := ap2OpenExpiry(map[string]any{"periodEnd": 5000000.0}, Ap2FromTermsOptions{Exp: &exp})
	if err == nil || v != 0 || !strings.Contains(err.Error(), "exp must not exceed the PCA period end") {
		t.Fatalf("%v %v", v, err)
	}
}

func TestK3xAp2OpenCheckoutMandateRefusesAMandateWithoutGrant(t *testing.T) {
	exp := 1.0
	mandate := map[string]any{"terms": map[string]any{"currency": "USD", "merchants": []any{}}}
	s, err := Ap2OpenCheckoutMandateFromPca(mandate, Ap2FromTermsOptions{Exp: &exp}, nil)
	if err == nil || s != "" || !strings.Contains(err.Error(), "\"undefined\" is not valid JSON") {
		t.Fatalf("%q %v", s, err)
	}
}

// With no clock given the binding is still built (iat 0), it does not dereference the missing clock.
func TestK3xAp2BindingWithoutAClockDoesNotPanic(t *testing.T) {
	m := killFixClosedMandate(t)
	in := killBindInput(m)
	in.Now = nil
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("panicked without a clock: %v", r)
		}
	}()
	_, _ = Ap2BuildPcaPaymentBinding(in)
}
