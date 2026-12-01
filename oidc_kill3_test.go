package pca

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// k6xSlowServer answers after the delay (or when the test ends).
func k6xSlowServer(t *testing.T, delay time.Duration) *httptest.Server {
	done := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(delay):
		case <-done:
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(func() { close(done); s.Close() })
	return s
}

// oidc.go oidcHTTPFetch: a positive TimeoutMs (in milliseconds) bounds the request; zero or a negative one leaves it unbounded.
func TestK6xOidcHTTPFetchTimeout(t *testing.T) {
	s := k6xSlowServer(t, 600*time.Millisecond)
	for _, ms := range []float64{1, 50} {
		start := time.Now()
		if res, err := oidcHTTPFetch(OidcFetchRequest{URL: s.URL, TimeoutMs: ms, MaxBytes: 100}); err == nil {
			t.Fatalf("timeout %vms: got a response %v", ms, res)
		}
		if time.Since(start) > 400*time.Millisecond {
			t.Fatalf("timeout %vms took %v", ms, time.Since(start))
		}
	}
	for _, ms := range []float64{0, -1} {
		res, err := oidcHTTPFetch(OidcFetchRequest{URL: s.URL, TimeoutMs: ms, MaxBytes: 100})
		if err != nil || res.Status != 200 || res.Body != "ok" {
			t.Fatalf("timeout %vms: %v %v", ms, res, err)
		}
	}
}

// oidc.go oidcImportJWK: a key taken from a key set (not passed directly) is not refused for its use or key_ops members.
func TestK6xOidcImportJWKSetMemberIgnoresUse(t *testing.T) {
	jwk := map[string]any{"kty": "oct", "k": "AQID", "use": "enc", "key_ops": []any{"sign"}}
	if k, err := oidcImportJWK(jwk, "HS256", false); err != nil || k == nil || len(k.HMAC) != 3 {
		t.Fatalf("%v %v", k, err)
	}
	if _, err := oidcImportJWK(jwk, "HS256", true); err == nil {
		t.Fatal("a directly passed key with use enc must be refused")
	}
}

// oidc.go CreateOidcJwks: the default response size limit is 1 MiB.
func TestK6xOidcJwksDefaultMaxBytes(t *testing.T) {
	var got int64
	r, err := CreateOidcJwks(OidcJwksOptions{JwksURI: "https://j.example/jwks", Now: func() float64 { return 1000 },
		Fetch: func(q OidcFetchRequest) (*OidcFetchResponse, error) {
			got = q.MaxBytes
			return &OidcFetchResponse{Status: 200, Body: `{"keys":[]}`}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = r(map[string]any{"alg": "RS256"})
	if got != 1024*1024 {
		t.Fatalf("default max bytes %d", got)
	}
}

// oidc.go oidcKeyFor: a configured jwksUri builds a key resolver.
func TestK6xOidcKeyForJwksURI(t *testing.T) {
	u := "https://j.example/jwks"
	r, err := oidcKeyFor(VerifyIdTokenOptions{JwksURI: &u})
	if err != nil || r == nil {
		t.Fatalf("resolver set %t, %v", r != nil, err)
	}
}
