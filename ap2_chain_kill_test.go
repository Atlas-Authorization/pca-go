package pca

import (
	"math"
	"testing"
)

func ap2kCommon() Ap2OpenMandateCommon {
	return Ap2OpenMandateCommon{Issuer: Ap2Issuer{Key: ap2KeyFor("issuer")}, AgentJwk: ap2PubOf("agent"), Iat: 100, Exp: 200, Salt: ap2CounterSalt()}
}

func ap2kWant(t *testing.T, tok string, err error, msg string) {
	t.Helper()
	if tok != "" || err == nil || err.Error() != msg {
		t.Errorf("got %q %v, want error %q", tok, err, msg)
	}
}

func TestAp2IssueRefusesABadAgentKey(t *testing.T) {
	_, want := Ap2AssertP256Jwk(nil, "agentJwk")
	c := ap2kCommon()
	c.AgentJwk = nil
	tok, err := Ap2IssueOpenPaymentMandate(Ap2OpenPaymentMandateInput{Ap2OpenMandateCommon: c})
	ap2kWant(t, tok, err, want.Error())
	tok, err = Ap2IssueOpenCheckoutMandate(Ap2OpenCheckoutMandateInput{Ap2OpenMandateCommon: c})
	ap2kWant(t, tok, err, want.Error())
}

func TestAp2IssueRefusesBadTimes(t *testing.T) {
	msg := "open mandate: need integer iat < exp (epoch seconds)"
	for _, c := range []struct{ iat, exp float64 }{{math.NaN(), 200}, {100, math.NaN()}, {100, 100}, {100, 50}, {100.5, 200}} {
		cm := ap2kCommon()
		cm.Iat, cm.Exp = c.iat, c.exp
		tok, err := Ap2IssueOpenPaymentMandate(Ap2OpenPaymentMandateInput{Ap2OpenMandateCommon: cm})
		ap2kWant(t, tok, err, msg)
		tok, err = Ap2IssueOpenCheckoutMandate(Ap2OpenCheckoutMandateInput{Ap2OpenMandateCommon: cm})
		ap2kWant(t, tok, err, msg)
	}
}

func TestAp2IssueRefusesMalformedConstraints(t *testing.T) {
	nullType := "Cannot read properties of null (reading 'type')"
	for _, c := range []struct {
		name    string
		payment bool
		cs      []any
		msg     string
	}{
		{"null payment constraint", true, []any{nil}, nullType},
		{"null checkout constraint", false, []any{nil}, nullType},
		{"payees not a list", true, []any{ap2Map("type", "payment.allowed_payees", "allowed", "x")}, "Cannot read properties of x (reading 'map')"},
		{"merchants not a list", false, []any{ap2Map("type", "checkout.allowed_merchants", "allowed", "x")}, "Cannot read properties of x (reading 'map')"},
		{"null line item", false, []any{ap2Map("type", "checkout.line_items", "items", []any{nil})}, "Cannot read properties of null (reading 'id')"},
		{"acceptable items not a list", false, []any{ap2Map("type", "checkout.line_items", "items", []any{ap2Map("id", "a", "acceptable_items", "x")})}, "Cannot read properties of x (reading 'map')"},
	} {
		var tok string
		var err error
		if c.payment {
			tok, err = Ap2IssueOpenPaymentMandate(Ap2OpenPaymentMandateInput{Ap2OpenMandateCommon: ap2kCommon(), Constraints: c.cs})
		} else {
			tok, err = Ap2IssueOpenCheckoutMandate(Ap2OpenCheckoutMandateInput{Ap2OpenMandateCommon: ap2kCommon(), Constraints: c.cs})
		}
		if tok != "" || err == nil || err.Error() != c.msg {
			t.Errorf("%s: got %q %v want %q", c.name, tok, err, c.msg)
		}
	}
}

func TestAp2IssueRefusesAnUnserializableElement(t *testing.T) {
	_, want := Ap2NewDisclosureBuilder("", ap2CounterSalt()).Element(func() {})
	if want == nil {
		t.Fatal("an unserializable value was disclosed")
	}
	cs := []any{ap2Map("type", "payment.allowed_payees", "allowed", []any{func() {}})}
	tok, err := Ap2IssueOpenPaymentMandate(Ap2OpenPaymentMandateInput{Ap2OpenMandateCommon: ap2kCommon(), Constraints: cs})
	ap2kWant(t, tok, err, want.Error())
	cs = []any{ap2Map("type", "checkout.allowed_merchants", "allowed", []any{func() {}})}
	tok, err = Ap2IssueOpenCheckoutMandate(Ap2OpenCheckoutMandateInput{Ap2OpenMandateCommon: ap2kCommon(), Constraints: cs})
	ap2kWant(t, tok, err, want.Error())
}

func TestAp2PresentClosedRefusesBadCommon(t *testing.T) {
	good := Ap2ClosedHopCommon{AgentKey: ap2KeyFor("agent"), Aud: "aud", Nonce: "n", Iat: 100}
	for _, c := range []struct {
		name string
		mod  func(*Ap2ClosedHopCommon)
		msg  string
	}{
		{"no aud", func(c *Ap2ClosedHopCommon) { c.Aud = "" }, "closed mandate: aud and nonce are required"},
		{"no nonce", func(c *Ap2ClosedHopCommon) { c.Nonce = "" }, "closed mandate: aud and nonce are required"},
		{"fractional iat", func(c *Ap2ClosedHopCommon) { c.Iat = 1.5 }, "closed mandate: iat must be an integer"},
		{"absent iat", func(c *Ap2ClosedHopCommon) { c.Iat = math.NaN() }, "closed mandate: iat must be an integer"},
	} {
		cm := good
		c.mod(&cm)
		tok, err := Ap2PresentClosedPayment(Ap2ClosedPaymentInput{Ap2ClosedHopCommon: cm})
		if tok != "" || err == nil || err.Error() != c.msg {
			t.Errorf("payment %s: got %q %v", c.name, tok, err)
		}
		tok, err = Ap2PresentClosedCheckout(Ap2ClosedCheckoutInput{Ap2ClosedHopCommon: cm})
		if tok != "" || err == nil || err.Error() != c.msg {
			t.Errorf("checkout %s: got %q %v", c.name, tok, err)
		}
	}
}
