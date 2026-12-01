package pca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
)

func TestP8xCoseKeyToJwkReturnsTheReadError(t *testing.T) {
	j, err := CoseKeyToJwk(nil)
	if err == nil || j != nil || err.Error() != "cose: unexpected end of input" {
		t.Fatalf("got %v %v", j, err)
	}
}

// The unsupported key type is named by its value, however it is encoded.
func TestP8xCoseKeyToJwkNamesTheKeyType(t *testing.T) {
	for _, c := range []struct {
		in   []byte
		want string
	}{
		{[]byte{0xa1, 0x01, 0x03}, "coseKeyToJwk: unsupported COSE key type (kty=3)"},
		{[]byte{0xa1, 0x01, 0xa0}, "coseKeyToJwk: unsupported COSE key type (kty=[object Map])"},
		{[]byte{0xa1, 0x01, 0x42, 0x01, 0x02}, "coseKeyToJwk: unsupported COSE key type (kty=1,2)"},
	} {
		j, err := CoseKeyToJwk(c.in)
		if err == nil || j != nil || err.Error() != c.want {
			t.Errorf("% x: got %v %v, want %q", c.in, j, err, c.want)
		}
	}
}

func TestP8xBuildApprovalChallengeRefusesABadAction(t *testing.T) {
	c, err := BuildApprovalChallenge(5, "render")
	if err == nil || c != nil {
		t.Fatalf("got %v %v", c, err)
	}
}

// Every member of the payment total must equal the canonical render.
func TestP8xSpcPaymentTotalMustMatchEachMember(t *testing.T) {
	origin := "https://shop.example"
	var e SpcPaymentExpectation
	e.TopOrigin = "https://top.example"
	e.Total.Currency, e.Total.Value = "USD", "10.00"
	e.PayeeOrigin = &origin
	pay := func(total map[string]any) map[string]any {
		return map[string]any{"rpId": "rp.example", "topOrigin": "https://top.example", "total": total, "payeeOrigin": origin}
	}
	const want = "clientData.payment.total does not equal the canonical render"
	for name, total := range map[string]map[string]any{
		"currency differs":   {"currency": "EUR", "value": "10.00"},
		"value differs":      {"currency": "USD", "value": "11.00"},
		"currency not text":  {"currency": 1.0, "value": "10.00"},
		"value not text":     {"currency": "USD", "value": 10.0},
		"both members empty": {},
	} {
		if got := SpcPaymentError(pay(total), e, "rp.example"); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
	if got := SpcPaymentError(pay(map[string]any{"currency": "USD", "value": "10.00"}), e, "rp.example"); got != "" {
		t.Fatalf("a matching total is accepted: %q", got)
	}
}

// An empty signature is refused, not indexed.
func TestP8xES256RefusesAnEmptySignature(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := wkPub(t, &k.PublicKey)
	if webauthnES256(nil, []byte("signed"), raw, false) || webauthnES256([]byte{}, []byte("signed"), raw, true) {
		t.Fatal("an empty signature must not verify")
	}
}
