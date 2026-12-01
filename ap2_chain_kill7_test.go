package pca

import "testing"

func p2xAp2SignedOpenCheckout(t *testing.T, constraints []any) string {
	t.Helper()
	m := ap2Map("vct", Ap2VctCheckoutOpen, "constraints", constraints, "cnf", ap2Map("jwk", ap2PubOf("agent")),
		"iat", ap2Num(100), "exp", ap2Num(200))
	tok, err := ap2SignRoot(ap2kCommon(), m, Ap2NewDisclosureBuilder("", ap2CounterSalt()))
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestP2xAp2IssueRefusesLineItemsThatAreNotAList(t *testing.T) {
	tok, err := Ap2IssueOpenCheckoutMandate(Ap2OpenCheckoutMandateInput{Ap2OpenMandateCommon: ap2kCommon(),
		Constraints: []any{ap2Map("type", "checkout.line_items", "items", "x")}})
	ap2kWant(t, tok, err, "Cannot read properties of x (reading 'map')")
}

func TestP2xAp2PresentClosedPaymentRefusesAnUnserializableMandate(t *testing.T) {
	_, want := Ap2NewDisclosureBuilder("", ap2CounterSalt()).Element(func() {})
	if want == nil {
		t.Fatal("an unserializable value was disclosed")
	}
	tok, err := Ap2PresentClosedPayment(Ap2ClosedPaymentInput{Ap2ClosedHopCommon: ap2k2Hop(ap2k2PayOpen(t, func(map[string]any) {})), TransactionID: "tx",
		Payee: ap2Map("id", "m1", "name", "M"), PaymentAmount: ap2Map("amount", ap2Num(5), "currency", "USD"),
		PaymentInstrument: ap2Map("id", "i1", "type", "card"), RiskData: map[string]any{"f": func() {}}})
	ap2kWant(t, tok, err, want.Error())
}

func TestP2xAp2VerifyWithoutAClockUsesTheWallClock(t *testing.T) {
	o := ap2k2Chain()
	o.Now = nil
	r := Ap2VerifyPaymentChain(ap2k2Closed(t, ap2k2PayOpen(t, func(map[string]any) {})), Ap2VerifyPaymentOptions{Ap2VerifyChainOptions: o})
	if r.OK {
		t.Fatalf("a mandate that expired in 1970 must not verify against the wall clock: %q", r.Reason)
	}
}

func TestP2xAp2VerifyWithoutAnIssuerResolver(t *testing.T) {
	o := ap2k2Chain()
	o.ResolveIssuerKey = nil
	r := Ap2VerifyPaymentChain(ap2k2Closed(t, ap2k2PayOpen(t, func(map[string]any) {})), Ap2VerifyPaymentOptions{Ap2VerifyChainOptions: o})
	if r.OK || r.Reason != "root: no issuer key for this header" {
		t.Fatalf("ok=%v %q", r.OK, r.Reason)
	}
}

func TestP2xAp2VerifyCheckoutChainRefusesAnOpenMandateWithOneProblem(t *testing.T) {
	open := p2xAp2SignedOpenCheckout(t, []any{ap2Map("type", "checkout.allowed_merchants", "allowed", []any{ap2Map("id", "m1", "name", "M")})})
	tok, err := Ap2PresentClosedCheckout(Ap2ClosedCheckoutInput{Ap2ClosedHopCommon: ap2k2Hop(open), CheckoutJwt: "not-a-jwt"})
	if err != nil {
		t.Fatal(err)
	}
	r := Ap2VerifyCheckoutChain(tok, Ap2VerifyCheckoutOptions{Ap2VerifyChainOptions: ap2k2Chain()})
	want := "open checkout mandate: constraints: must contain a checkout.line_items constraint"
	if r.OK || r.Reason != want {
		t.Fatalf("ok=%v %q", r.OK, r.Reason)
	}
}

func TestP2xAp2VerifyPaymentChainRefusesAClosedMandateWithOneProblem(t *testing.T) {
	tok, err := ap2PresentHop(ap2k2Hop(ap2k2PayOpen(t, func(map[string]any) {})), func(b *Ap2DisclosureBuilder, _ *Ap2SdJwtHop) (map[string]any, error) {
		return ap2Map("vct", Ap2VctPayment, "payee", ap2Map("id", "m1", "name", "M"),
			"payment_amount", ap2Map("amount", ap2Num(5), "currency", "USD"), "payment_instrument", ap2Map("id", "i1", "type", "card")), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	r := Ap2VerifyPaymentChain(tok, Ap2VerifyPaymentOptions{Ap2VerifyChainOptions: ap2k2Chain()})
	if r.OK || r.Reason != "closed payment mandate: transaction_id: required string" {
		t.Fatalf("ok=%v %q", r.OK, r.Reason)
	}
}

func TestP2xAp2VerifyCheckoutChainRefusesAWrongCheckoutHash(t *testing.T) {
	tok, err := ap2PresentHop(ap2k2Hop(ap2k2CheckoutOpen(t)), func(b *Ap2DisclosureBuilder, _ *Ap2SdJwtHop) (map[string]any, error) {
		sd, err := b.Property("checkout_jwt", "not-a-jwt")
		if err != nil {
			return nil, err
		}
		return ap2Map("_sd", []any{sd}, "vct", Ap2VctCheckout, "checkout_hash", "wrong"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	r := Ap2VerifyCheckoutChain(tok, Ap2VerifyCheckoutOptions{Ap2VerifyChainOptions: ap2k2Chain()})
	if r.OK || r.Reason != "checkout_hash does not match checkout_jwt" {
		t.Fatalf("ok=%v %q", r.OK, r.Reason)
	}
}
