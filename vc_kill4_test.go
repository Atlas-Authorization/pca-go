package pca

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

func TestK4xVcVerifyRefusesANonCanonicalDisclosure(t *testing.T) {
	vc, err := PassportToVC(map[string]any{}, n4yVcArgs())
	if err != nil {
		t.Fatal(err)
	}
	_, want := decodeCanonicalBase64url("!!!")
	if want == nil {
		t.Fatal("control: the sample must be refused by the decoder")
	}
	if _, err := VerifyPassportVC(vc+"!!!", n4yVcPub(), VerifyPassportVCOptions{}); err == nil || err.Error() != want.Error() {
		t.Errorf("got %v want %v", err, want)
	}
}

func TestK4xVcVerifyRefusesATokenWithoutAVcClaim(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64u := base64.RawURLEncoding.EncodeToString
	header := b64u([]byte(`{"alg":"EdDSA","typ":"vc+sd-jwt"}`))
	payload := b64u([]byte(`{"_sd_alg":"sha-256","iss":"did:example:i"}`))
	tok := header + "." + payload + "." + b64u(ed25519.Sign(priv, []byte(header+"."+payload))) + "~"
	if _, err := VerifyPassportVC(tok, pub, VerifyPassportVCOptions{}); err == nil || err.Error() != "pca-vc: missing vc claim" {
		t.Errorf("got %v", err)
	}
}

func TestK4xVcSignRequestSurfacesAnAbsentCoveredComponent(t *testing.T) {
	// a header named like the derived @authority component is covered, and the URL has no host to derive it from
	out, err := SignRequestMessage(SignRequestArgs{Method: "GET", URL: "not-a-url", Headers: []HTTPHeader{{"host", "h"}, {"@authority", "a"}}, Seed: vcKillSeed(), KeyID: "k"})
	if err == nil || out != nil {
		t.Errorf("got %v %v", out, err)
	}
}

func TestK4xVcParseComponentsRefusesAMisplacedOrUnclosedList(t *testing.T) {
	for _, in := range []string{`x("a")`, `("a"`, `"a")`} {
		if c, ok := vcParseComponents(in); ok || c != nil {
			t.Errorf("%q: %v %v", in, c, ok)
		}
	}
}

func TestK4xVcVerifyRequestRefusesAShortKeyAndAForeignAlgorithm(t *testing.T) {
	out, hs := vcKillSigned(t, nil)
	a := VerifyRequestArgs{Method: "GET", URL: "https://example.com/x", Headers: hs, SignatureInput: out["signatureInput"].(string), Signature: out["signature"].(string)}
	if !VerifyRequestSignature(a, vcKillPub()) {
		t.Fatal("control: the signature verifies")
	}
	if VerifyRequestSignature(a, vcKillPub()[:31]) {
		t.Error("a 31-byte key")
	}
	params := `("@method");created=1;keyid="k";alg="rsa-pss-sha512"`
	b := VerifyRequestArgs{Method: "GET", URL: "https://example.com/", SignatureInput: "sig1=" + params}
	b.Signature = "sig1=:" + vcKillSign("\"@method\": GET\n\"@signature-params\": "+params) + ":"
	if VerifyRequestSignature(b, vcKillPub()) {
		t.Error("an alg parameter other than ed25519 accepted")
	}
}
