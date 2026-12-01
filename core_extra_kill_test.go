package pca

import (
	"math"
	"testing"
)

// A PCActn that cannot be canonicalized yields no receipt, from ReceiptFor and from AppendReceipt alike.
func TestReceiptForRefusesUncanonicalAction(t *testing.T) {
	p := map[string]any{"iat": 1.0, "action": map[string]any{"verb": "read", "resource": "r"}, "x": math.NaN()}
	if r, err := ReceiptFor("", 0, p, ReceiptVerify{Allow: true}, nil); err == nil || r.Hash != "" {
		t.Fatalf("ReceiptFor: %+v, %v", r, err)
	}
	log, err := AppendReceipt(nil, p, ReceiptVerify{Allow: true}, nil)
	if err == nil || log != nil {
		t.Fatalf("AppendReceipt: %v, %v", log, err)
	}
}

// An infinite allocation is refused with the finite-and-non-negative message, from either sign.
func TestSubBudgetRefusesInfiniteAllocation(t *testing.T) {
	for _, a := range []float64{math.Inf(1), math.Inf(-1), math.NaN(), -1} {
		if _, err := SubBudget(TrustBudget{B: 10}, a); err == nil || err.Error() != "allocation must be finite and >= 0" {
			t.Errorf("alloc %v: %v", a, err)
		}
	}
}
