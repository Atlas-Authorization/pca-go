package pca

import "testing"

// A checkout that breaks exactly one open constraint is still refused, and the single violation is reported.
func TestN7zAp2VerifyCheckoutChainRefusesASingleViolation(t *testing.T) {
	payload := ap2Map("id", "c1", "currency", "USD",
		"line_items", []any{ap2Map("id", "l1", "item", ap2Map("id", "other", "title", "Other", "price", ap2Num(100)), "quantity", ap2Num(1))},
		"totals", []any{ap2Map("type", "total", "amount", ap2Num(100))})
	jwt, err := Ap2SignJwtEs256(map[string]any{}, payload, ap2KeyFor("merchant"))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := Ap2PresentClosedCheckout(Ap2ClosedCheckoutInput{Ap2ClosedHopCommon: ap2k2Hop(ap2k2CheckoutOpen(t)), CheckoutJwt: jwt})
	if err != nil {
		t.Fatal(err)
	}
	r := Ap2VerifyCheckoutChain(tok, Ap2VerifyCheckoutOptions{Ap2VerifyChainOptions: ap2k2Chain(),
		ResolveMerchantKey: func(map[string]any) map[string]any { return ap2PubOf("merchant") }})
	if r.OK || len(r.Violations) != 1 {
		t.Fatalf("ok=%v reason=%q violations=%v", r.OK, r.Reason, r.Violations)
	}
	if want := "open checkout constraints violated: " + r.Violations[0]; r.Reason != want {
		t.Errorf("reason %q", r.Reason)
	}
}
