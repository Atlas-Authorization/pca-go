package pca

import "testing"

func TestN3xSpcExpectationRefusesUnrepresentableMinorUnits(t *testing.T) {
	r := map[string]any{"fields": []any{
		map[string]any{"class": "money.amount", "unit": map[string]any{"kind": "money", "ccy": "USD", "exp": 19.0}, "value": 5.0},
		map[string]any{"class": "party.payee", "value": "Shop"},
	}}
	if got, err := ActionSpcExpectation(r, "https://a.example", ""); err == nil || got != nil {
		t.Fatalf("an exponent over 18 must be refused: %v %v", got, err)
	}
}

func TestN3xCibaApprovalDetailsRefusesAMalformedRender(t *testing.T) {
	if got, err := ActionCibaApprovalDetails(map[string]any{}); err == nil || got != nil {
		t.Fatalf("%v %v", got, err)
	}
}
