package pca

import (
	"strings"
	"testing"
)

// ap2k2PayOpen signs an open payment mandate straight through the root signer, so a mandate the issuer would refuse can be tested.
func ap2k2PayOpen(t *testing.T, edit func(m map[string]any)) string {
	t.Helper()
	m := ap2Map("vct", Ap2VctPaymentOpen,
		"constraints", []any{ap2Map("type", "payment.reference", "conditional_transaction_id", "tx")},
		"cnf", ap2Map("jwk", ap2PubOf("agent")), "iat", ap2Num(100), "exp", ap2Num(200))
	edit(m)
	tok, err := ap2SignRoot(ap2kCommon(), m, Ap2NewDisclosureBuilder("", ap2CounterSalt()))
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func ap2k2Hop(open string) Ap2ClosedHopCommon {
	return Ap2ClosedHopCommon{Open: open, AgentKey: ap2KeyFor("agent"), Aud: "aud", Nonce: "n", Iat: 150, Salt: ap2CounterSalt()}
}

func ap2k2Closed(t *testing.T, open string) string {
	t.Helper()
	tok, err := Ap2PresentClosedPayment(Ap2ClosedPaymentInput{Ap2ClosedHopCommon: ap2k2Hop(open), TransactionID: "tx",
		Payee: ap2Map("id", "m1", "name", "M"), PaymentAmount: ap2Map("amount", ap2Num(5), "currency", "USD"),
		PaymentInstrument: ap2Map("id", "i1", "type", "card")})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func ap2k2Chain() Ap2VerifyChainOptions {
	now := 150.0
	return Ap2VerifyChainOptions{ResolveIssuerKey: func(map[string]any) map[string]any { return ap2PubOf("issuer") },
		ExpectedAudience: "aud", ExpectedNonce: "n", Now: &now}
}

func TestAp2VerifyPaymentChainRefusesAnOpenMandateWithOneProblem(t *testing.T) {
	// the only problem is the missing payment.reference constraint: one problem must still refuse
	tok := ap2k2Closed(t, ap2k2PayOpen(t, func(m map[string]any) {
		m["constraints"] = []any{ap2Map("type", "payment.amount_range", "currency", "USD", "max", ap2Num(100))}
	}))
	r := Ap2VerifyPaymentChain(tok, Ap2VerifyPaymentOptions{Ap2VerifyChainOptions: ap2k2Chain()})
	want := "open payment mandate: constraints: must contain a payment.reference constraint"
	if r.OK || r.Reason != want {
		t.Errorf("got ok=%v %q, want %q", r.OK, r.Reason, want)
	}
}

func TestAp2VerifyPaymentChainRequiresOpenExpiry(t *testing.T) {
	tok := ap2k2Closed(t, ap2k2PayOpen(t, func(m map[string]any) { delete(m, "exp") }))
	r := Ap2VerifyPaymentChain(tok, Ap2VerifyPaymentOptions{Ap2VerifyChainOptions: ap2k2Chain()})
	want := "open payment mandate: an open mandate must carry exp"
	if r.OK || r.Reason != want {
		t.Errorf("got ok=%v %q, want %q", r.OK, r.Reason, want)
	}
}

func TestAp2PresentClosedPaymentRefusesANonAsciiHopHash(t *testing.T) {
	// a non-ASCII trailing disclosure makes the sd_hash input un-hashable; the hop must not be signed
	open := ap2k2PayOpen(t, func(map[string]any) {}) + "é~"
	tok, err := Ap2PresentClosedPayment(Ap2ClosedPaymentInput{Ap2ClosedHopCommon: ap2k2Hop(open), TransactionID: "tx",
		Payee: ap2Map("id", "m1", "name", "M"), PaymentAmount: ap2Map("amount", ap2Num(5), "currency", "USD"),
		PaymentInstrument: ap2Map("id", "i1", "type", "card")})
	ap2kWant(t, tok, err, "digest input must be ASCII")
}

func ap2k2CheckoutOpen(t *testing.T) string {
	t.Helper()
	item := ap2Map("id", "a", "quantity", ap2Num(1), "acceptable_items", []any{ap2Map("id", "sku", "title", "Sku")})
	tok, err := Ap2IssueOpenCheckoutMandate(Ap2OpenCheckoutMandateInput{Ap2OpenMandateCommon: ap2kCommon(),
		Constraints: []any{ap2Map("type", "checkout.line_items", "items", []any{item})}})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestAp2PresentClosedCheckoutRefusesANonAsciiCheckoutJwt(t *testing.T) {
	tok, err := Ap2PresentClosedCheckout(Ap2ClosedCheckoutInput{Ap2ClosedHopCommon: ap2k2Hop(ap2k2CheckoutOpen(t)), CheckoutJwt: "é"})
	ap2kWant(t, tok, err, "digest input must be ASCII")
}

func TestAp2VerifyCheckoutChainRefusesAMalformedCheckoutJwt(t *testing.T) {
	tok, err := Ap2PresentClosedCheckout(Ap2ClosedCheckoutInput{Ap2ClosedHopCommon: ap2k2Hop(ap2k2CheckoutOpen(t)), CheckoutJwt: "not-a-jwt"})
	if err != nil {
		t.Fatal(err)
	}
	r := Ap2VerifyCheckoutChain(tok, Ap2VerifyCheckoutOptions{Ap2VerifyChainOptions: ap2k2Chain()})
	if r.OK || r.Reason != "checkout_jwt: must be header.payload.signature" {
		t.Errorf("got ok=%v %q", r.OK, r.Reason)
	}
}

func TestAp2IssueRefusesAnUnserializableAcceptableItem(t *testing.T) {
	_, want := Ap2NewDisclosureBuilder("", ap2CounterSalt()).Element(func() {})
	item := ap2Map("id", "a", "acceptable_items", []any{func() {}})
	tok, err := Ap2IssueOpenCheckoutMandate(Ap2OpenCheckoutMandateInput{Ap2OpenMandateCommon: ap2kCommon(),
		Constraints: []any{ap2Map("type", "checkout.line_items", "items", []any{item})}})
	if want == nil || tok != "" || err == nil || !strings.HasPrefix(err.Error(), want.Error()) || err.Error() != want.Error() {
		t.Errorf("got %q %v, want %v", tok, err, want)
	}
}
