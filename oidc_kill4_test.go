package pca

import (
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestP2xOidcHTTPFetchSendsAcceptHeader(t *testing.T) {
	var got string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Accept")
		_, _ = w.Write([]byte("ok"))
	}))
	defer s.Close()
	res, err := oidcHTTPFetch(OidcFetchRequest{URL: s.URL, MaxBytes: 100})
	if err != nil || res.Body != "ok" {
		t.Fatalf("%v %v", res, err)
	}
	if got != "application/json" {
		t.Fatalf("accept header %q", got)
	}
}

func TestP2xOidcHTTPFetchReportsATransportError(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	res, err := oidcHTTPFetch(OidcFetchRequest{URL: "http://" + addr, MaxBytes: 100})
	if err == nil || res != nil {
		t.Fatalf("a refused connection is an error: %v %v", res, err)
	}
}

func TestP2xOidcHTTPFetchReadsExactlyOneByteOverTheLimit(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a", 20)))
	}))
	defer s.Close()
	res, err := oidcHTTPFetch(OidcFetchRequest{URL: s.URL, MaxBytes: 5})
	if err != nil || len(res.Body) != 6 {
		t.Fatalf("limit+1 bytes: %v %v", res, err)
	}
}

func TestP2xOidcHTTPFetchReportsABodyReadError(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("short"))
		panic(http.ErrAbortHandler)
	}))
	defer s.Close()
	res, err := oidcHTTPFetch(OidcFetchRequest{URL: s.URL, MaxBytes: 1000})
	if err == nil || res != nil {
		t.Fatalf("a truncated body is an error: %v %v", res, err)
	}
}

// A body larger than the read limit is closed, which makes the transport drop the connection.
func TestP2xOidcHTTPFetchClosesTheBody(t *testing.T) {
	closed := make(chan struct{}, 4)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chunk := []byte(strings.Repeat("a", 65536))
		for i := 0; i < 512; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	s.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateClosed {
			closed <- struct{}{}
		}
	}
	s.Start()
	defer s.Close()
	if _, err := oidcHTTPFetch(OidcFetchRequest{URL: s.URL, MaxBytes: 10}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the response body was never closed")
	}
}

func TestP2xOidcFetchNilResponseIsAnError(t *testing.T) {
	f := OidcFetch(func(OidcFetchRequest) (*OidcFetchResponse, error) { return nil, nil })
	res, err := f.do(OidcFetchRequest{URL: "https://x"})
	if res != nil || err == nil || err.Error() != "fetch returned no response" {
		t.Fatalf("%v %v", res, err)
	}
}

func TestP2xOidcDiscoverRefusesAnEmptyIssuer(t *testing.T) {
	_, err := DiscoverOidc("", DiscoverOidcOptions{})
	if err == nil || err.Error() != "discoverOidc: issuer must be a non-empty string" {
		t.Fatalf("got %v", err)
	}
}

func TestP2xOidcDiscoverRefusesInvalidJSON(t *testing.T) {
	_, err := DiscoverOidc("https://iss.example", DiscoverOidcOptions{Fetch: func(OidcFetchRequest) (*OidcFetchResponse, error) {
		return &OidcFetchResponse{Status: 200, Body: "{not json"}, nil
	}})
	if err == nil || err.Error() != "discoverOidc: https://iss.example/.well-known/openid-configuration did not return valid JSON" {
		t.Fatalf("got %v", err)
	}
}

func TestP2xOidcDiscoverRefusesAnEmptyJwksURI(t *testing.T) {
	no := false
	_, err := DiscoverOidc("https://iss.example", DiscoverOidcOptions{RequireHttps: &no, Fetch: func(OidcFetchRequest) (*OidcFetchResponse, error) {
		return &OidcFetchResponse{Status: 200, Body: `{"issuer":"https://iss.example","jwks_uri":""}`}, nil
	}})
	if err == nil || err.Error() != `discoverOidc: metadata is missing a string "jwks_uri"` {
		t.Fatalf("got %v", err)
	}
}

func TestP2xOidcLocalJWKSetCurveFilters(t *testing.T) {
	const none = "no applicable key found in the JSON Web Key Set"
	set := func(crv string) OidcKeyResolver {
		r, err := NewLocalJWKSet(map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": crv, "x": "AA", "y": "AA"}}})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if _, err := set("P-256")(map[string]any{"alg": "ES256"}); err != nil {
		t.Fatalf("a P-256 key fits ES256: %v", err)
	}
	if _, err := set("P-384")(map[string]any{"alg": "ES256"}); err == nil || err.Error() != none {
		t.Fatalf("ES256 needs a P-256 key: %v", err)
	}
	if _, err := set("P-256")(map[string]any{"alg": "ES256K"}); err == nil || err.Error() != none {
		t.Fatalf("ES256K needs a secp256k1 key: %v", err)
	}
	if _, err := set("secp256k1")(map[string]any{"alg": "ES256K"}); err == nil || err.Error() != "unsupported EC curve" {
		t.Fatalf("a secp256k1 key is selected for ES256K, then refused as an unsupported curve: %v", err)
	}
}

func TestP2xOidcExportPublicJWKEd448(t *testing.T) {
	x := make([]byte, 57)
	x[0] = 7
	jwk := ExportPublicJWK(&JOSEKey{Ed448: x})
	if jwk["kty"] != "OKP" || jwk["crv"] != "Ed448" || jwk["x"] != base64.RawURLEncoding.EncodeToString(x) {
		t.Fatalf("%v", jwk)
	}
}

func TestP2xOidcKeyForReturnsAKeyDirectly(t *testing.T) {
	key := &JOSEKey{Kty: "oct", HMAC: []byte{1}}
	r, err := oidcKeyFor(VerifyIdTokenOptions{Key: key})
	if err != nil || r == nil {
		t.Fatalf("a *JOSEKey is a key source: %t %v", r != nil, err)
	}
	if got, err := r(nil); err != nil || got != key {
		t.Fatalf("%v %v", got, err)
	}
	fn := func(map[string]any) (*JOSEKey, error) { return key, nil }
	r, err = oidcKeyFor(VerifyIdTokenOptions{Key: fn})
	if err != nil || r == nil {
		t.Fatalf("a resolver func is a key source: %t %v", r != nil, err)
	}
	if got, err := r(nil); err != nil || got != key {
		t.Fatalf("%v %v", got, err)
	}
}

func TestP2xOidcHalfHashRefusalCarriesNoValue(t *testing.T) {
	if got, ok := oidcHalfHash("v", "HS"); ok || got != "" {
		t.Fatalf("%q %v", got, ok)
	}
	if got, ok := oidcHalfHash("v", "RSA"); ok || got != "" {
		t.Fatalf("%q %v", got, ok)
	}
}

func TestP2xOidcVerifyIdTokenRefusesAnEmptyToken(t *testing.T) {
	aud := "a"
	_, err := VerifyIdToken("", VerifyIdTokenOptions{Issuer: "https://i", Audience: &aud})
	ce, ok := err.(*CodedError)
	if !ok || ce.Code != "invalid_token" || ce.Msg != "verifyIdToken: idToken must be a non-empty string" {
		t.Fatalf("got %v", err)
	}
}
