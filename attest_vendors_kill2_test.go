package pca

import (
	"strings"
	"testing"
)

func TestN2xEcdsaP256PublicKeyRefusesOffCurveCompressedPoint(t *testing.T) {
	sec1 := make([]byte, 33)
	sec1[0], sec1[32] = 0x02, 0x01 // x = 1 has no point on P-256
	if _, err := EcdsaP256PublicKey(sec1); err == nil || err.Error() != "bad point: not on the P-256 curve" {
		t.Fatalf("err = %v", err)
	}
}

func TestN2xVerifyCrlSpkiRefusesUnreadableIssuerKey(t *testing.T) {
	revoked, why := VerifyCrlSpki([]byte{0x30, 0x00}, []byte{1, 2, 3}, 0)
	if revoked != nil || !strings.HasPrefix(why, "CRL issuer key unreadable: ") {
		t.Fatalf("%v %q", revoked, why)
	}
}

func TestN2xVendorJSONStatusBoundaries(t *testing.T) {
	at := func(status int) error {
		_, err := vendorJSON(func(string) (VendorFetchResponse, error) {
			return VendorFetchResponse{Status: status, Body: []byte("{}")}, nil
		}, "https://example.test/jwks", "jwks")
		return err
	}
	for _, s := range []int{200, 299} {
		if err := at(s); err != nil {
			t.Errorf("status %d must be accepted: %v", s, err)
		}
	}
	for _, s := range []int{199, 300} {
		if err := at(s); err == nil || !strings.Contains(err.Error(), "HTTP") {
			t.Errorf("status %d must be refused: %v", s, err)
		}
	}
}
