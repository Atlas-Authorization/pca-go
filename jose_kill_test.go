package pca

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"math/big"
	"crypto/rsa"
	"testing"
)

func joseKillB64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func TestJoseDefaultMaxBytes(t *testing.T) {
	v := DefaultMaxJWSBytes
	if v != 65536 {
		t.Fatalf("default max %d", v)
	}
}

func TestCanonicalJWEKeepsCheckingAfterAnEmptyKeySegment(t *testing.T) {
	if _, err := AssertCanonicalCompactJWS("e30..AA.AA.AA", 5, 0, false); err != nil {
		t.Fatalf("an empty encrypted key is allowed: %v", err)
	}
	if _, err := AssertCanonicalCompactJWS("e30..AA.A!.AA", 5, 0, false); err == nil {
		t.Fatal("a later bad segment must still be refused")
	}
}

func TestImportPublicJWKRefusals(t *testing.T) {
	_, err := ImportPublicJWK(map[string]any{"kty": "OKP", "crv": "Ed25519"})
	if err == nil || err.Error() != `JWK "x" missing or not a string` {
		t.Fatalf("missing x: %v", err)
	}
	_, err = ImportPublicJWK(map[string]any{"kty": "OKP", "crv": "Ed25519", "d": "AA", "x": "AA"})
	if err == nil || err.Error() != "JWK carries private key material" {
		t.Fatalf("private member: %v", err)
	}
	n := base64.RawURLEncoding.EncodeToString([]byte{0x80, 1, 2, 3})
	for _, c := range []struct {
		e  []byte
		ok bool
	}{{[]byte{1}, false}, {[]byte{2}, false}, {[]byte{4}, false}, {[]byte{3}, true}, {[]byte{1, 0, 1}, true}} {
		_, err := ImportPublicJWK(map[string]any{"kty": "RSA", "n": n, "e": base64.RawURLEncoding.EncodeToString(c.e)})
		if c.ok != (err == nil) {
			t.Fatalf("exponent %v: ok=%v err=%v", c.e, c.ok, err)
		}
		if !c.ok && err.Error() != "malformed RSA JWK exponent" {
			t.Fatalf("exponent %v: %v", c.e, err)
		}
	}
}

func TestJoseKeyFitsRules(t *testing.T) {
	if joseKeyFits("ES512", &JOSEKey{Kty: "EC", Crv: "P-256"}) || joseKeyFits("ES512", &JOSEKey{Kty: "OKP", Crv: "P-521"}) {
		t.Fatal("ES512 needs an EC P-521 key")
	}
	if !joseKeyFits("ES512", &JOSEKey{Kty: "EC", Crv: "P-521"}) {
		t.Fatal("EC P-521 fits ES512")
	}
	small := &JOSEKey{Kty: "RSA", RSA: &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 1023), E: 65537}}
	big2048 := &JOSEKey{Kty: "RSA", RSA: &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 2047), E: 65537}}
	if joseKeyFits("RS256", small) || !joseKeyFits("RS256", big2048) {
		t.Fatal("RSA moduli under 2048 bits do not fit")
	}
}

func TestJOSEVerifyRefusesAKeyThatDoesNotFitTheAlgorithm(t *testing.T) {
	seed := make([]byte, 32)
	priv := ed25519.NewKeyFromSeed(seed)
	in := []byte("input")
	sig := ed25519.Sign(priv, in)
	pub := priv.Public().(ed25519.PublicKey)
	if !JOSEVerify("EdDSA", &JOSEKey{Kty: "OKP", Crv: "Ed25519", Ed25519: pub}, in, sig) {
		t.Fatal("the fitting key verifies")
	}
	if JOSEVerify("EdDSA", &JOSEKey{Kty: "EC", Crv: "P-256", Ed25519: pub}, in, sig) {
		t.Fatal("a key of another kty verifies nothing")
	}
}

func joseKillVerify(token string, o JWTVerifyOptions) error {
	key := &JOSEKey{Kty: "OKP", Crv: "Ed25519", Ed25519: ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)}
	_, _, err := JWTVerify(token, func(map[string]any) (*JOSEKey, error) { return key, nil }, o, 1000)
	return err
}

func joseKillMsg(t *testing.T, err error) string {
	t.Helper()
	var je *JOSEError
	if !errors.As(err, &je) {
		t.Fatalf("want a JOSEError, got %v", err)
	}
	return je.Msg
}

func TestJWTVerifyHeaderAndClaimRefusals(t *testing.T) {
	o := JWTVerifyOptions{Algorithms: []string{"EdDSA"}}
	if m := joseKillMsg(t, joseKillVerify(joseKillB64(`[1]`)+".e30.AA", o)); m != "JWS Protected Header must be an object" {
		t.Fatalf("array header: %q", m)
	}
	if m := joseKillMsg(t, joseKillVerify(joseKillB64(`{"alg":"EdDSA","crit":["x"]}`)+".e30.AA", o)); m != "Extension Header Parameter not recognized" {
		t.Fatalf("unknown crit: %q", m)
	}
	hdr, _ := jsonObject("alg", "EdDSA")
	sign := func(payload rawJSON) string {
		tok, err := SignCompactEdDSA(hdr, payload, make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	if m := joseKillMsg(t, joseKillVerify(sign(`[1]`), o)); m != "JWT Claims Set must be a top-level JSON object" {
		t.Fatalf("array payload: %q", m)
	}
	age := JWTVerifyOptions{Algorithms: []string{"EdDSA"}, MaxTokenAge: 60}
	err := joseKillVerify(sign(`{}`), age)
	var je *JOSEError
	if !errors.As(err, &je) || je.Claim != "iat" || je.Msg != `missing required "iat" claim` {
		t.Fatalf("a token without iat under a max age: %v", err)
	}
}
