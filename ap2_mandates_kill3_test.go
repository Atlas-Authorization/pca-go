package pca

import "testing"

func TestM1xAp2FromMinorUnitsRefusesABadCurrency(t *testing.T) {
	v, err := Ap2FromMinorUnits(500.0, "usd")
	if err == nil || v != 0 {
		t.Fatalf("got %v %v", v, err)
	}
	if v, err := Ap2FromMinorUnits(500.0, "USD"); err != nil || v != 5 {
		t.Fatalf("control: %v %v", v, err)
	}
}
