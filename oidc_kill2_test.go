package pca

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"sync/atomic"
	"testing"
)

func TestN6yOidcNilFetchUsesHTTPAndReportsTheError(t *testing.T) {
	var f OidcFetch
	res, err := f.do(OidcFetchRequest{URL: "://not-a-url"})
	if err == nil || res != nil {
		t.Fatalf("a nil fetch uses net/http and fails on a bad URL: %v %v", res, err)
	}
}

func TestN6yOidcImportJWKGates(t *testing.T) {
	x := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, v := range []any{"x", nil, map[string]any{}, map[string]any{"kty": 5.0}} {
		if _, err := oidcImportJWK(v, "EdDSA", true); err == nil || !strings.Contains(err.Error(), "key is not a JWK") {
			t.Errorf("%v: %v", v, err)
		}
	}
	for _, ops := range [][]any{{"verify"}, {"sign", "verify"}, {"verify", "sign"}} {
		jwk := map[string]any{"kty": "OKP", "crv": "Ed25519", "x": x, "key_ops": ops}
		if _, err := oidcImportJWK(jwk, "EdDSA", true); err != nil && strings.Contains(err.Error(), "key_ops") {
			t.Errorf("%v allows verify: %v", ops, err)
		}
	}
	jwk := map[string]any{"kty": "OKP", "crv": "Ed25519", "x": x, "key_ops": []any{"sign"}}
	if _, err := oidcImportJWK(jwk, "EdDSA", true); err == nil || !strings.Contains(err.Error(), "key_ops do not allow verify") {
		t.Errorf("sign-only key_ops: %v", err)
	}
	if _, err := oidcImportJWK(map[string]any{"kty": "oct", "k": "!!!"}, "HS256", true); err == nil || !strings.Contains(err.Error(), "malformed oct JWK") {
		t.Errorf("a malformed oct key: %v", err)
	}
	if k, err := oidcImportJWK(map[string]any{"kty": "oct", "k": "AQID"}, "HS256", true); err != nil || k == nil || len(k.HMAC) != 3 {
		t.Errorf("a good oct key: %v %v", k, err)
	}
}

func TestN6yOidcLocalJWKSetAlgFamilyAndEdDSACurve(t *testing.T) {
	const none = "no applicable key found in the JSON Web Key Set"
	rs, err := NewLocalJWKSet(map[string]any{"keys": []any{map[string]any{"kty": "OKP", "crv": "X25519", "x": "AA"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rs(map[string]any{"alg": "HS256"}); err == nil || !strings.Contains(err.Error(), `Unsupported "alg" value for a JSON Web Key Set`) {
		t.Errorf("an HMAC alg has no key family: %v", err)
	}
	if _, err := rs(map[string]any{"alg": "EdDSA"}); err == nil || err.Error() != none {
		t.Errorf("an X25519 key is not an EdDSA key: %v", err)
	}
}

func TestN6yOidcJwksUriRequired(t *testing.T) {
	if _, err := CreateOidcJwks(OidcJwksOptions{}); err == nil || err.Error() != "createOidcJwks: jwksUri is required" {
		t.Fatalf("got %v", err)
	}
}

// A key without a kid is not recorded under the empty kid: a token naming kid "" still triggers a refetch.
func TestN6yOidcJwksKeyWithoutKidIsNotAnEmptyKid(t *testing.T) {
	var fetches int32
	zero := 0.0
	r, err := CreateOidcJwks(OidcJwksOptions{JwksURI: "https://j.example/jwks", CooldownSec: &zero, Now: func() float64 { return 1000 },
		Fetch: func(OidcFetchRequest) (*OidcFetchResponse, error) {
			atomic.AddInt32(&fetches, 1)
			return &OidcFetchResponse{Status: 200, Body: `{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB"}]}`}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = r(map[string]any{"alg": "RS256", "kid": ""})
	_, _ = r(map[string]any{"alg": "RS256", "kid": ""})
	if n := atomic.LoadInt32(&fetches); n != 2 {
		t.Fatalf("fetches %d, want 2", n)
	}
}

func TestN6yOidcHalfHashAlgSuffix(t *testing.T) {
	sum := sha256.Sum256([]byte("v"))
	want := base64.RawURLEncoding.EncodeToString(sum[:16])
	for _, alg := range []string{"RS256", "256", "ES256"} {
		if got, ok := oidcHalfHash("v", alg); !ok || got != want {
			t.Errorf("%s: %q %v", alg, got, ok)
		}
	}
	if _, ok := oidcHalfHash("v", "HS"); ok {
		t.Error("an alg without a size suffix has no half hash")
	}
}

func TestN6yOidcProjectClaimsMissingMembers(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{"iss": "i", "sub": "s", "aud": "a", "iat": 1.0, "exp": 2.0}
	}
	for member, code := range map[string]string{"iss": "issuer", "sub": "claims", "aud": "audience", "iat": "issued_at", "exp": "expired"} {
		p := base()
		delete(p, member)
		_, err := oidcProjectClaims(p, VerifyIdTokenOptions{})
		ce, ok := err.(*CodedError)
		if !ok || ce.Code != code {
			t.Errorf("missing %s: %v", member, err)
		}
	}
}
