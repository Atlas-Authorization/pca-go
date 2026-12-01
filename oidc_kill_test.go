package pca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"math"
	"strings"
	"testing"
)

func killOidcOutcome(err error) string {
	var ce *CodedError
	if errors.As(err, &ce) {
		return "coded:" + ce.Code
	}
	var je *JOSEError
	if errors.As(err, &je) {
		return "jose:" + je.Kind
	}
	if err == nil {
		return "ok"
	}
	return "other"
}

func TestKillOidcDiscoverMaxBytes(t *testing.T) {
	inf, zero, neg := math.Inf(-1), 0.0, -5.0
	meta := `{"issuer":"https://iss.example","jwks_uri":"https://iss.example/jwks"}`
	for _, c := range []struct {
		in   *float64
		want int64
	}{{&inf, DefaultMaxDiscoveryBytes}, {&zero, 0}, {&neg, 0}, {nil, DefaultMaxDiscoveryBytes}} {
		var got int64 = -1
		_, _ = DiscoverOidc("https://iss.example", DiscoverOidcOptions{MaxBytes: c.in, Fetch: func(r OidcFetchRequest) (*OidcFetchResponse, error) {
			got = r.MaxBytes
			return &OidcFetchResponse{Status: 200, Body: meta}, nil
		}})
		if got != c.want {
			t.Fatalf("max bytes %v: request carried %d want %d", c.in, got, c.want)
		}
	}
	m, err := DiscoverOidc("https://iss.example", DiscoverOidcOptions{MaxBytes: &inf, Fetch: func(OidcFetchRequest) (*OidcFetchResponse, error) {
		return &OidcFetchResponse{Status: 200, Body: meta}, nil
	}})
	if err != nil || m["jwks_uri"] != "https://iss.example/jwks" {
		t.Fatalf("a -Inf limit must fall back to the default: %v", err)
	}
}

func TestKillOidcDiscoverEmptyIssuerMember(t *testing.T) {
	_, err := DiscoverOidc("https://iss.example", DiscoverOidcOptions{Fetch: func(OidcFetchRequest) (*OidcFetchResponse, error) {
		return &OidcFetchResponse{Status: 200, Body: `{"issuer":"","jwks_uri":"https://iss.example/jwks"}`}, nil
	}})
	if err == nil || err.Error() != `discoverOidc: metadata is missing a string "issuer"` {
		t.Fatalf("got %v", err)
	}
}

func TestKillOidcKtyOfAlg(t *testing.T) {
	for _, c := range []struct {
		in   any
		want string
	}{{"RS", "RSA"}, {"PS", "RSA"}, {"ES", "EC"}, {"Ed", "OKP"}, {"R", ""}, {"", ""}, {"HS256", ""}, {nil, ""}, {5, ""}} {
		if got := oidcKtyOfAlg(c.in); got != c.want {
			t.Fatalf("%v: got %q want %q", c.in, got, c.want)
		}
	}
}

func TestKillOidcLocalJWKSetAlgAndCurveFilters(t *testing.T) {
	const none = "no applicable key found in the JSON Web Key Set"
	rs, err := NewLocalJWKSet(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "alg": "RS384", "n": "AQAB", "e": "AQAB"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rs(map[string]any{"alg": "RS256"}); err == nil || err.Error() != none {
		t.Fatalf("a JWK alg that differs from the token alg must not match: %v", err)
	}
	ec, err := NewLocalJWKSet(map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ec(map[string]any{"alg": "ES512"}); err == nil || err.Error() != none {
		t.Fatalf("ES512 needs a P-521 key: %v", err)
	}
	e5, err := NewLocalJWKSet(map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-521", "x": "AA", "y": "AA"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e5(map[string]any{"alg": "ES512"}); err != nil {
		t.Fatalf("a P-521 key fits ES512: %v", err)
	}
}

func TestKillOidcJwksTimeoutAndFetchGate(t *testing.T) {
	now := func() float64 { return 1000 }
	run := func(timeout, maxBytes *float64, res *OidcFetchResponse, ferr error) string {
		r, err := CreateOidcJwks(OidcJwksOptions{JwksURI: "https://j.example/jwks", TimeoutMs: timeout, MaxBytes: maxBytes, Now: now,
			Fetch: func(OidcFetchRequest) (*OidcFetchResponse, error) { return res, ferr }})
		if err != nil {
			t.Fatal(err)
		}
		_, err = r(map[string]any{"alg": "RS256"})
		return killOidcOutcome(err)
	}
	okBody := `{"keys":[]}`
	max32, over, frac := float64(math.MaxUint32), float64(math.MaxUint32)+1, 1.5
	if g := run(&max32, nil, &OidcFetchResponse{Status: 200, Body: okBody}, nil); g != "jose:invalid" {
		t.Fatalf("timeout 2^32-1 is a whole millisecond count: %s", g)
	}
	if g := run(&over, nil, &OidcFetchResponse{Status: 200, Body: okBody}, nil); g != "coded:keys" {
		t.Fatalf("timeout above 2^32-1: %s", g)
	}
	if g := run(&frac, nil, &OidcFetchResponse{Status: 200, Body: okBody}, nil); g != "coded:keys" {
		t.Fatalf("fractional timeout: %s", g)
	}
	for _, c := range []struct {
		status int
		want   string
	}{{199, "coded:keys"}, {200, "jose:invalid"}, {299, "jose:invalid"}, {300, "coded:keys"}, {500, "coded:keys"}} {
		if g := run(nil, nil, &OidcFetchResponse{Status: c.status, Body: okBody}, nil); g != c.want {
			t.Fatalf("status %d: %s want %s", c.status, g, c.want)
		}
	}
	if g := run(nil, nil, nil, errors.New("down")); g != "coded:keys" {
		t.Fatalf("transport error: %s", g)
	}
	m11, m10 := 11.0, 10.0
	if g := run(nil, &m11, &OidcFetchResponse{Status: 200, Body: okBody}, nil); g != "jose:invalid" {
		t.Fatalf("body at the limit: %s", g)
	}
	if g := run(nil, &m10, &OidcFetchResponse{Status: 200, Body: okBody}, nil); g != "coded:keys" {
		t.Fatalf("body over the limit: %s", g)
	}
}

func TestKillOidcJwksZeroOptionsAndClock(t *testing.T) {
	zero := 0.0
	if _, err := CreateOidcJwks(OidcJwksOptions{JwksURI: "https://j.example/jwks", CooldownSec: &zero, CacheMaxAgeSec: &zero, MaxBytes: &zero, TimeoutMs: &zero}); err != nil {
		t.Fatalf("zero is a valid option value: %v", err)
	}
	for _, v := range []float64{math.Inf(-1), math.Inf(1), math.NaN()} {
		v := v
		r, err := CreateOidcJwks(OidcJwksOptions{JwksURI: "https://j.example/jwks", Now: func() float64 { return v },
			Fetch: func(OidcFetchRequest) (*OidcFetchResponse, error) {
				return &OidcFetchResponse{Status: 200, Body: `{"keys":[]}`}, nil
			}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = r(map[string]any{"alg": "RS256"})
		var ce *CodedError
		if !errors.As(err, &ce) || ce.Code != "keys" || ce.Msg != "the clock returned a non-finite time" {
			t.Fatalf("clock %v: %v", v, err)
		}
	}
}

func TestKillOidcExportPublicJWKCoordinateWidth(t *testing.T) {
	for _, c := range []struct {
		crv   string
		curve elliptic.Curve
		n     int
	}{{"P-256", elliptic.P256(), 32}, {"P-521", elliptic.P521(), 66}} {
		priv, err := ecdsa.GenerateKey(c.curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		jwk := ExportPublicJWK(&JOSEKey{Kty: "EC", Crv: c.crv, EC: &priv.PublicKey})
		for _, m := range []string{"x", "y"} {
			b, err := base64.RawURLEncoding.DecodeString(jwk[m].(string))
			if err != nil || len(b) != c.n {
				t.Fatalf("%s %s: %d bytes want %d (%v)", c.crv, m, len(b), c.n, err)
			}
		}
	}
}

func TestKillOidcMapJoseError(t *testing.T) {
	e := oidcMapJoseError(errors.New("x")).(*CodedError)
	if e.Code != "invalid_token" || e.Msg != "id token verification failed" {
		t.Fatalf("%v", e)
	}
	e = oidcMapJoseError(&JOSEError{Kind: "expired", Claim: "iat"}).(*CodedError)
	if e.Code != "issued_at" || e.Msg != "id token is older than the maximum accepted age" {
		t.Fatalf("%v", e)
	}
	e = oidcMapJoseError(&JOSEError{Kind: "expired", Claim: "exp"}).(*CodedError)
	if e.Code != "expired" || e.Msg != "id token has expired" {
		t.Fatalf("%v", e)
	}
}

func TestKillOidcKeyFor(t *testing.T) {
	uri := "https://j.example/jwks"
	if r, err := oidcKeyFor(VerifyIdTokenOptions{JwksURI: &uri}); err != nil || r == nil {
		t.Fatalf("a jwks uri builds a resolver: %v", err)
	}
	_, err := oidcKeyFor(VerifyIdTokenOptions{})
	var ce *CodedError
	if !errors.As(err, &ce) || ce.Code != "config" || ce.Msg != "verifyIdToken: no key source (pass opts.key, opts.jwksUri, or opts.discover)" {
		t.Fatalf("no key source: %v", err)
	}
	_, err = oidcKeyFor(VerifyIdTokenOptions{Issuer: "https://iss.example", Discover: true, Fetch: func(OidcFetchRequest) (*OidcFetchResponse, error) {
		return nil, errors.New("down")
	}})
	if err == nil || !strings.Contains(err.Error(), "fetch of") {
		t.Fatalf("a failed discovery is returned: %v", err)
	}
}

func TestKillOidcMaxTokenAgeBoundary(t *testing.T) {
	aud := "a"
	for _, c := range []struct {
		age  float64
		code string
	}{{0, "invalid_token"}, {0.5, "invalid_token"}, {-1, "config"}, {math.NaN(), "config"}} {
		age := c.age
		_, err := VerifyIdToken("x", VerifyIdTokenOptions{Issuer: "https://i", Audience: &aud, MaxTokenAgeSec: &age})
		var ce *CodedError
		if !errors.As(err, &ce) || ce.Code != c.code {
			t.Fatalf("age %v: %v", c.age, err)
		}
	}
}

func TestKillOidcProjectClaimsMissingNonce(t *testing.T) {
	p := map[string]any{"iss": "i", "sub": "s", "aud": "a", "iat": 1.0, "exp": 2.0}
	n := "n"
	_, err := oidcProjectClaims(p, VerifyIdTokenOptions{Nonce: &n})
	var ce *CodedError
	if !errors.As(err, &ce) || ce.Code != "nonce" || ce.Msg != "id token is missing the expected nonce" {
		t.Fatalf("%v", err)
	}
	p["nonce"] = "m"
	_, err = oidcProjectClaims(p, VerifyIdTokenOptions{Nonce: &n})
	if !errors.As(err, &ce) || ce.Code != "nonce" || ce.Msg != "id token nonce does not match the expected value" {
		t.Fatalf("%v", err)
	}
}
