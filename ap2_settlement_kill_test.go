package pca

import "testing"

func TestAp2ToAtomicUnitsZeroDecimals(t *testing.T) {
	got, err := Ap2ToAtomicUnits(map[string]any{"amount": 500.0, "currency": "USD"}, 0.0)
	if err != nil || got != "5" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestAp2ToAtomicUnitsInexactIsRefusedWithEmptyResult(t *testing.T) {
	got, err := Ap2ToAtomicUnits(map[string]any{"amount": 1.0, "currency": "USD"}, 0.0)
	if got != "" || err == nil || err.Error() != "x402: amount 1 cannot be expressed in atomic units with 0 decimals" {
		t.Fatalf("got %q, %v", got, err)
	}
}

// A context member that is present but null takes the default, like an absent one.
func TestAp2OrNullMemberTakesDefault(t *testing.T) {
	if got := ap2Or(map[string]any{"k": nil}, "k", "d"); got != "d" {
		t.Fatalf("got %v", got)
	}
	if got := ap2Or(map[string]any{"k": "v"}, "k", "d"); got != "v" {
		t.Fatalf("got %v", got)
	}
	if got := ap2Or(nil, "k", "d"); got != "d" {
		t.Fatalf("got %v", got)
	}
}

// A payload that cannot be serialised is an error, with no result.
func TestAp2X402SettlementUnserialisablePayloadIsRefused(t *testing.T) {
	payment := map[string]any{"transaction_id": make(chan int), "payment_amount": map[string]any{"amount": 100.0, "currency": "USD"}}
	out, err := Ap2X402Settlement(payment, nil)
	if err == nil || out != nil {
		t.Fatalf("got %v, %v", out, err)
	}
}
