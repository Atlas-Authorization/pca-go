package pca

import (
	"math"
	"testing"
)

func TestN3xAp2ToMinorUnitsUnknownCurrencyReturnsZero(t *testing.T) {
	v, err := Ap2ToMinorUnits(1.0, "NOT-A-CURRENCY")
	if err == nil || v != 0 {
		t.Fatalf("%v %v", v, err)
	}
}

func TestN3xAp2ToMinorUnitsAmountBounds(t *testing.T) {
	if v, err := Ap2ToMinorUnits(0.5, "USD"); err != nil || v != 50 {
		t.Fatalf("0.5: %v %v", v, err)
	}
	if v, err := Ap2ToMinorUnits(0.0, "USD"); err != nil || v != 0 {
		t.Fatalf("0: %v %v", v, err)
	}
	for _, bad := range []any{"x", math.NaN(), math.Inf(1), -1.0, -0.5} {
		if v, err := Ap2ToMinorUnits(bad, "USD"); err == nil || v != 0 {
			t.Fatalf("%v accepted: %v %v", bad, v, err)
		}
	}
}

func TestN3xAp2OpenPaymentMandateExecutionDateMustBeString(t *testing.T) {
	has := func(v any) bool {
		for _, p := range Ap2OpenPaymentMandateProblems(v) {
			if p == "execution_date: must be a string" {
				return true
			}
		}
		return false
	}
	if !has(map[string]any{"execution_date": 5.0}) {
		t.Fatal("a numeric execution_date must be a problem")
	}
	if has(map[string]any{"execution_date": "2026-01-01"}) || has(map[string]any{}) {
		t.Fatal("a string or absent execution_date is fine")
	}
}
