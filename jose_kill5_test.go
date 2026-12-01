package pca

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func p5JoseSign(t *testing.T, payload rawJSON) string {
	t.Helper()
	hdr, _ := jsonObject("alg", "EdDSA")
	tok, err := SignCompactEdDSA(hdr, payload, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestP5xJoseCanonicalGateBomAndPayload(t *testing.T) {
	bom := b64.EncodeToString([]byte("\xef\xbb\xbf"))
	if _, err := AssertCanonicalCompactJWS(bom+".e30.AA", 3, 0, false); err == nil || err.Error() != "non-canonical compact JWS: bom" {
		t.Fatalf("a header of only a byte-order mark: %v", err)
	}
	tok := b64.EncodeToString([]byte(`{"alg":"x"}`)) + "." + b64.EncodeToString([]byte("not json")) + ".AA"
	if _, err := AssertCanonicalCompactJWS(tok, 3, 0, true); err == nil || !strings.Contains(err.Error(), "bad-json") {
		t.Fatalf("a payload that is not JSON: %v", err)
	}
}

func TestP5xJoseImportPublicJWKRefusalMessages(t *testing.T) {
	k, err := ImportPublicJWK(nil)
	if k != nil || err == nil || err.Error() != "JWK must be an object" {
		t.Fatalf("nil: %v %v", k, err)
	}
	k, err = ImportPublicJWK(map[string]any{"kty": "EC", "crv": "P-111", "x": "AA", "y": "AA"})
	if k != nil || err == nil || err.Error() != "unsupported EC curve" {
		t.Fatalf("curve: %v %v", k, err)
	}
	k, err = ImportPublicJWK(map[string]any{"kty": "oct", "k": "AA"})
	if k != nil || err == nil || err.Error() != "unsupported JWK kty" {
		t.Fatalf("kty: %v %v", k, err)
	}
}

func TestP5xJoseKeyFitsES384(t *testing.T) {
	if !joseKeyFits("ES384", &JOSEKey{Kty: "EC", Crv: "P-384"}) {
		t.Fatal("EC P-384 fits ES384")
	}
	if joseKeyFits("ES384", &JOSEKey{Kty: "OKP", Crv: "P-384"}) || joseKeyFits("ES384", &JOSEKey{Kty: "EC", Crv: "P-256"}) {
		t.Fatal("ES384 needs an EC P-384 key")
	}
}

func TestP5xJoseThumbprintMissingMemberReturnsEmpty(t *testing.T) {
	s, err := JWKThumbprint(map[string]any{"kty": "OKP", "crv": "Ed25519"}, "")
	if s != "" || err == nil || err.Error() != `"x" Parameter missing or invalid` {
		t.Fatalf("got %q %v", s, err)
	}
}

func TestP5xJoseJSONObjectSeparatesMembers(t *testing.T) {
	got, err := jsonObject("a", "x", "b", "y", "c", "z")
	if err != nil || got != `{"a":"x","b":"y","c":"z"}` {
		t.Fatalf("%q %v", got, err)
	}
}

func TestP5xJoseSignRefusesAShortSeed(t *testing.T) {
	for _, n := range []int{0, 31, 33} {
		tok, err := SignCompactEdDSA(`{"alg":"EdDSA"}`, `{}`, make([]byte, n))
		if tok != "" || err == nil || err.Error() != "an Ed25519 secret key must be 32 bytes" {
			t.Fatalf("%d: %q %v", n, tok, err)
		}
	}
}

func TestP5xJoseJWTVerifyEarlyRefusals(t *testing.T) {
	o := JWTVerifyOptions{Algorithms: []string{"EdDSA"}}
	for _, tok := range []string{"e30.e30", "e30.e30.AA.AA", "!!!.e30.AA"} {
		if m := joseKillMsg(t, joseKillVerify(tok, o)); m != "Invalid Compact JWS" {
			t.Fatalf("%q: %q", tok, m)
		}
	}
	if m := joseKillMsg(t, joseKillVerify(joseKillB64(`{"alg":"EdDSA","crit":["b64"],"b64":"x"}`)+".e30.AA", o)); m != `The "b64" (base64url-encode payload) Header Parameter must be a boolean` {
		t.Fatalf("b64 not a boolean: %q", m)
	}
}

func TestP5xJoseJWTVerifySurfacesAKeyLookupError(t *testing.T) {
	tok := p5JoseSign(t, `{}`)
	_, _, err := JWTVerify(tok, func(map[string]any) (*JOSEKey, error) { return nil, errors.New("nokey") }, JWTVerifyOptions{Algorithms: []string{"EdDSA"}}, 1000)
	if err == nil || err.Error() != "nokey" {
		t.Fatalf("got %v", err)
	}
}

func TestP5xJoseJWTVerifyRefusesAnInvalidUtf8Payload(t *testing.T) {
	tok := p5JoseSign(t, rawJSON("{\"a\":\"\xff\"}"))
	if m := joseKillMsg(t, joseKillVerify(tok, JWTVerifyOptions{Algorithms: []string{"EdDSA"}})); m != "JWT Claims Set must be a top-level JSON object" {
		t.Fatalf("got %q", m)
	}
}

func TestP5xJoseJWTVerifyNormalizesClaimNumbers(t *testing.T) {
	tok := p5JoseSign(t, `{"n":1e2}`)
	key := &JOSEKey{Kty: "OKP", Crv: "Ed25519", Ed25519: ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)}
	_, p, err := JWTVerify(tok, func(map[string]any) (*JOSEKey, error) { return key, nil }, JWTVerifyOptions{Algorithms: []string{"EdDSA"}}, 1000)
	if err != nil || p["n"] != json.Number("100") {
		t.Fatalf("got %v %v", p, err)
	}
}

func TestP5xJoseJWTVerifyAudienceIsRequired(t *testing.T) {
	tok := p5JoseSign(t, `{}`)
	err := joseKillVerify(tok, JWTVerifyOptions{Algorithms: []string{"EdDSA"}, Audience: []string{"rs"}})
	var je *JOSEError
	if !errors.As(err, &je) || je.Claim != "aud" || je.Msg != `missing required "aud" claim` {
		t.Fatalf("got %v", err)
	}
}
