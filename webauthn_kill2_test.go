package pca

import "testing"

// A failed read reports offset zero.
func TestN5xCoseReadErrorsReportOffsetZero(t *testing.T) {
	for _, in := range [][]byte{
		{0x19, 0x01},       // an argument cut short
		{0xa1, 0x41, 0x00}, // a byte-string map key
		nil,
	} {
		_, p, err := coseRead(in, 0)
		if err == nil || p != 0 {
			t.Fatalf("% x: got offset %d err %v", in, p, err)
		}
	}
	_, p, err := coseRead([]byte{0xa1, 0x41, 0x00, 0x00}, 0)
	if err == nil || err.Error() != "cose: non-integer map key" || p != 0 {
		t.Fatalf("non-integer key: offset %d err %v", p, err)
	}
}

func TestN5xResolveKeyReturnsTheCoseError(t *testing.T) {
	_, _, err := webauthnResolveKey([]byte{0x05})
	if err == nil || err.Error() != "coseKeyToJwk: COSE_Key is not a CBOR map" {
		t.Fatalf("got %v", err)
	}
}

// With no payee name expected, the payee origin is still checked.
func TestN5xSpcPaymentChecksTheOriginWithoutAName(t *testing.T) {
	origin := "https://shop.example"
	var e SpcPaymentExpectation
	e.TopOrigin = "https://top.example"
	e.Total.Currency, e.Total.Value = "USD", "10.00"
	e.PayeeOrigin = &origin
	pay := func(po string) map[string]any {
		return map[string]any{"rpId": "rp.example", "topOrigin": "https://top.example", "total": map[string]any{"currency": "USD", "value": "10.00"}, "payeeOrigin": po}
	}
	if got := SpcPaymentError(pay("https://evil.example"), e, "rp.example"); got != "clientData.payment.payeeOrigin does not equal the canonical render" {
		t.Fatalf("got %q", got)
	}
	if got := SpcPaymentError(pay(origin), e, "rp.example"); got != "" {
		t.Fatalf("a matching payment is accepted: %q", got)
	}
}
