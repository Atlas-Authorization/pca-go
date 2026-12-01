package pca

import (
	"encoding/base64"
	"strings"
	"testing"
)

// jose.go ImportPublicJWK: an EC member that fails to decode or has the wrong length is "malformed EC JWK", whichever member and
// whichever way it is wrong (a decode error that still yields a full-length prefix counts too).
func TestN1yImportPublicJWKMalformedEC(t *testing.T) {
	good := strings.Repeat("A", 64) // 48 bytes: P-384
	short := strings.Repeat("A", 60)
	for name, xy := range map[string][2]string{
		"x decode error, full-length prefix": {good + "!", good},
		"y decode error, full-length prefix": {good, good + "!"},
		"x short":                            {short, good},
		"y short":                            {good, short},
	} {
		_, err := ImportPublicJWK(map[string]any{"kty": "EC", "crv": "P-384", "x": xy[0], "y": xy[1]})
		if err == nil || err.Error() != "malformed EC JWK" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// jose.go ImportPublicJWK: every way an RSA modulus or exponent can be malformed is refused with the same message, and a
// four-byte exponent is still fine.
func TestN1yImportPublicJWKMalformedRSA(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	n := enc([]byte{0x80, 1, 2, 3})
	e := enc([]byte{1, 0, 1})
	for name, ne := range map[string][2]string{
		"empty modulus":                    {"", e},
		"modulus decode error, has bytes": {"AAAAAAAA!", e},
		"exponent decode error, has bytes": {n, "AQAB!"},
		"empty exponent":                   {n, ""},
		"five-byte exponent":               {n, enc([]byte{1, 0, 0, 0, 1})},
	} {
		_, err := ImportPublicJWK(map[string]any{"kty": "RSA", "n": ne[0], "e": ne[1]})
		if err == nil || err.Error() != "malformed RSA JWK" {
			t.Errorf("%s: %v", name, err)
		}
	}
	k, err := ImportPublicJWK(map[string]any{"kty": "RSA", "n": n, "e": enc([]byte{0, 1, 0, 1})})
	if err != nil || k.RSA.E != 65537 {
		t.Fatalf("four-byte exponent: %v %v", k, err)
	}
}

// jose.go JWKThumbprint: a refusal returns the empty string with its error.
func TestN1yJWKThumbprintRefusalsReturnEmpty(t *testing.T) {
	if s, err := JWKThumbprint(map[string]any{"kty": "nope"}, ""); s != "" || err == nil || err.Error() != `"kty" (Key Type) Parameter missing or unsupported` {
		t.Fatalf("kty: %q %v", s, err)
	}
	okp := map[string]any{"kty": "OKP", "crv": "Ed25519", "x": "AAAA"}
	if s, err := JWKThumbprint(okp, "md5"); s != "" || err == nil || err.Error() != "digest must be sha256, sha384 or sha512" {
		t.Fatalf("digest: %q %v", s, err)
	}
}

// jose.go jsonObject: a trailing key without a value is dropped, not read past the end.
func TestN1yJSONObjectOddArguments(t *testing.T) {
	got, err := jsonObject("a", "x", "b")
	if err != nil || got != `{"a":"x"}` {
		t.Fatalf("%q %v", got, err)
	}
}

// jose.go JWTVerify: a header without an alg, and a crit entry that is an empty string, are refused with their own messages.
func TestN1yJWTVerifyAlgAndCritRefusals(t *testing.T) {
	o := JWTVerifyOptions{Algorithms: []string{"EdDSA"}}
	if m := joseKillMsg(t, joseKillVerify(joseKillB64(`{}`)+".e30.AA", o)); m != `JWS "alg" (Algorithm) Header Parameter missing or invalid` {
		t.Fatalf("no alg: %q", m)
	}
	const want = `"crit" (Critical) Header Parameter must be an array of non-empty strings`
	if m := joseKillMsg(t, joseKillVerify(joseKillB64(`{"alg":"EdDSA","crit":[""]}`)+".e30.AA", o)); m != want {
		t.Fatalf("empty crit entry: %q", m)
	}
	if m := joseKillMsg(t, joseKillVerify(joseKillB64(`{"alg":"EdDSA","crit":[1]}`)+".e30.AA", o)); m != want {
		t.Fatalf("non-string crit entry: %q", m)
	}
}
