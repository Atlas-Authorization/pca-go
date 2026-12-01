package pca

import "testing"

func TestP5xAp2ToAtomicUnitsRefusalsReturnEmpty(t *testing.T) {
	amt := map[string]any{"amount": 100.0, "currency": "USD"}
	got, err := Ap2ToAtomicUnits(amt, 19.0)
	if got != "" || err == nil {
		t.Fatalf("decimals 19: %q, %v", got, err)
	}
	got, err = Ap2ToAtomicUnits(map[string]any{"amount": -1.0, "currency": "USD"}, 6.0)
	if got != "" || err == nil {
		t.Fatalf("negative amount: %q, %v", got, err)
	}
}

func TestP5xAp2StripeSptRefusesNonStringCurrency(t *testing.T) {
	payment := map[string]any{
		"payment_instrument": map[string]any{"type": "shared_payment_token", "id": "spt_1"},
		"payment_amount":     map[string]any{"amount": 100.0, "currency": 5.0},
	}
	out, err := Ap2StripeSptSettlement(payment, nil)
	if err == nil || out != nil {
		t.Fatalf("got %v, %v", out, err)
	}
}
