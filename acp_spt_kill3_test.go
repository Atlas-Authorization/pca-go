package pca

import "testing"

func p2xSptTok() map[string]any {
	return map[string]any{
		"object": AcpStripeSptObject, "id": "spt_abc", "created": 1.0, "livemode": true, "deactivated_at": nil, "deactivated_reason": nil,
		"usage_limits": map[string]any{"currency": "usd", "max_amount": 100.0, "expires_at": 500.0},
	}
}

func TestP2xAcpSptUsableCurrencyMustBeString(t *testing.T) {
	r, err := AcpStripeSptUsable(p2xSptTok(), map[string]any{"now": 1.0, "amount": 5.0, "currency": 7.0})
	if err == nil || err.Error() != "use.currency.toLowerCase is not a function" || r != nil {
		t.Fatalf("%v %v", r, err)
	}
}

func TestP2xAcpSptWithinClaimsCurrencyMustBeString(t *testing.T) {
	r, err := AcpStripeSptWithinClaims(p2xSptTok(), map[string]any{"amount": 100.0, "currency": 7.0, "exp": 900000.0})
	if err == nil || err.Error() != "claims.currency.toLowerCase is not a function" || r != nil {
		t.Fatalf("%v %v", r, err)
	}
}

func TestP2xAcpUsageLimitsForNullAuthority(t *testing.T) {
	r, err := AcpStripeUsageLimitsFor(nil)
	if err == nil || err.Error() != "Cannot read properties of null (reading 'maxAmount')" || r != nil {
		t.Fatalf("%v %v", r, err)
	}
}

func TestP2xAcpUsageLimitsForMaxAmountOneIsAccepted(t *testing.T) {
	r, err := AcpStripeUsageLimitsFor(map[string]any{"maxAmount": 1.0, "currency": "USD"})
	if err != nil || r["currency"] != "usd" || r["max_amount"] != jsNumber(1) {
		t.Fatalf("%v %v", r, err)
	}
	if _, err := AcpStripeUsageLimitsFor(map[string]any{"maxAmount": 0.0, "currency": "usd"}); err == nil {
		t.Fatal("zero must be refused")
	}
}
