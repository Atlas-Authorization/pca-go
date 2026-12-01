package pca

import (
	"encoding/json"
	"errors"
	"math"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestL2EFetchMaaCertsDefaultsAndStatusBoundary(t *testing.T) {
	iss := "https://x.attest.azure.net"
	body := []byte(`{"keys":[{"kid":"k1","kty":"RSA","x5c":["AAAA"]}]}`)
	var gotTimeout, gotMax int64
	o := FetchMaaCertsOptions{Fetch: func(_ string, to, mx int64) (MaaFetchResponse, error) {
		gotTimeout, gotMax = to, mx
		return MaaFetchResponse{Status: 299, ContentLength: -1, Body: body}, nil
	}}
	if _, err := FetchMaaCerts(iss, o); err != nil {
		t.Fatalf("status 299 is a success: %v", err)
	}
	if gotTimeout != 10_000 || gotMax != 1_048_576 {
		t.Errorf("defaults %d %d", gotTimeout, gotMax)
	}
}

func TestL2EFetchMaaCertsTimeoutAndPanic(t *testing.T) {
	iss := "https://x.attest.azure.net"
	release := make(chan struct{})
	defer close(release)
	_, err := FetchMaaCerts(iss, FetchMaaCertsOptions{TimeoutMs: 20, Fetch: func(string, int64, int64) (MaaFetchResponse, error) {
		<-release
		return MaaFetchResponse{}, nil
	}})
	if err == nil || !strings.Contains(err.Error(), "timed out after 20 ms") {
		t.Errorf("a stuck fetch must time out: %v", err)
	}
	_, err = FetchMaaCerts(iss, FetchMaaCertsOptions{Fetch: func(string, int64, int64) (MaaFetchResponse, error) { panic("kaput") }})
	if err == nil || err.Error() != "kaput" {
		t.Errorf("a panicking fetch is an error: %v", err)
	}
}

func TestL2EDefaultMaaFetch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/s299":
			w.WriteHeader(299)
		case "/s300":
			w.WriteHeader(300)
		case "/s302":
			w.Header().Set("Location", "/s200")
			w.WriteHeader(302)
		case "/s399":
			w.WriteHeader(399)
		case "/s400":
			w.WriteHeader(400)
		case "/long":
			_, _ = w.Write([]byte(strings.Repeat("a", 100)))
		case "/short":
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("abc"))
		default:
			_, _ = w.Write([]byte("hello"))
		}
	}))
	defer srv.Close()
	for _, p := range []string{"/s300", "/s302", "/s399"} {
		if _, err := DefaultMaaFetch(srv.URL+p, 5000, 1000); err == nil || err.Error() != "redirect refused" {
			t.Errorf("%s: %v", p, err)
		}
	}
	for p, want := range map[string]int{"/s299": 299, "/s400": 400, "/ok": 200} {
		res, err := DefaultMaaFetch(srv.URL+p, 5000, 1000)
		if err != nil || res.Status != want {
			t.Errorf("%s: %+v %v", p, res, err)
		}
	}
	res, err := DefaultMaaFetch(srv.URL+"/ok", 5000, 1000)
	if err != nil || string(res.Body) != "hello" || res.URL != srv.URL+"/ok" || res.ContentLength != 5 {
		t.Errorf("a plain answer: %+v %v", res, err)
	}
	res, err = DefaultMaaFetch(srv.URL+"/long", 5000, 10)
	if err != nil || len(res.Body) != 11 {
		t.Errorf("one byte over the limit is read so the caller can refuse: %d %v", len(res.Body), err)
	}
	if _, err := DefaultMaaFetch(srv.URL+"/short", 5000, 1000); err == nil {
		t.Error("a truncated body is an error")
	}
}

func TestL2EMaaSubjectNames(t *testing.T) {
	if cn, ok := maaSoleCn("CN=abc"); !ok || cn != "abc" {
		t.Errorf("sole cn: %q %v", cn, ok)
	}
	if cn, ok := maaSoleCn("O=x"); ok || cn != "" {
		t.Errorf("a subject without a CN has none: %q %v", cn, ok)
	}
	if cn, ok := maaLeafCn("O=x\nCN=leaf"); !ok || cn != "leaf" {
		t.Errorf("leaf cn: %q %v", cn, ok)
	}
	if cn, ok := maaLeafCn("O=x"); ok || cn != "" {
		t.Errorf("no leaf cn: %q %v", cn, ok)
	}
}

func l2eCertOf(t *testing.T, pub any) *attCert {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return &attCert{RawSPKI: der}
}

func TestL2EMaaKeyStrength(t *testing.T) {
	if s, err := maaKeyStrengthError(&attCert{}); err == nil || s != "" {
		t.Errorf("an unreadable key is an error: %q %v", s, err)
	}
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if s, err := maaKeyStrengthError(l2eCertOf(t, edPub)); err != nil || s != "key type 'ed25519' not allowed" {
		t.Errorf("ed25519: %q %v", s, err)
	}
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if s, err := maaKeyStrengthError(l2eCertOf(t, &p256.PublicKey)); err != nil || s != "" {
		t.Errorf("P-256 is allowed: %q %v", s, err)
	}
	p224, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if s, err := maaKeyStrengthError(l2eCertOf(t, &p224.PublicKey)); err != nil || !strings.HasPrefix(s, "EC curve '") || !strings.HasSuffix(s, "' not allowed") {
		t.Errorf("P-224 is not allowed: %q %v", s, err)
	}
	k2047, err := rsa.GenerateKey(rand.Reader, 2047)
	if err != nil {
		t.Fatal(err)
	}
	if s, err := maaKeyStrengthError(l2eCertOf(t, &k2047.PublicKey)); err != nil || s != "RSA key size 2047 outside 2048..8192" {
		t.Errorf("2047 bits: %q %v", s, err)
	}
	k2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if s, err := maaKeyStrengthError(l2eCertOf(t, &k2048.PublicKey)); err != nil || s != "" {
		t.Errorf("2048 bits: %q %v", s, err)
	}
}

func TestL2EMaaSafeVerifyUnreadableSigner(t *testing.T) {
	if maaSafeVerify(&attCert{}, &attCert{}) {
		t.Error("a signer whose key cannot be read verifies nothing")
	}
}

func TestL2EMaaSafeInt(t *testing.T) {
	type c struct {
		in   any
		want int64
		ok   bool
	}
	for _, x := range []c{
		{json.Number("-5"), -5, true}, {json.Number("-0"), 0, false}, {json.Number("abc"), 0, false}, {json.Number("1.5"), 0, false},
		{math.Copysign(0, -1), 0, false}, {float64(1), 1, true}, {math.NaN(), 0, false}, {math.Inf(1), 0, false}, {math.Inf(-1), 0, false},
		{math.Pow(2, 60), 0, false}, {5, 5, true}, {int64(7), 7, true}, {"12", 12, true}, {"bad", 0, false}, {" 1", 0, false}, {"", 0, false},
		{maaMaxSafeInt, maaMaxSafeInt, true}, {maaMaxSafeInt + 1, 0, false}, {-maaMaxSafeInt, -maaMaxSafeInt, true}, {-maaMaxSafeInt - 1, 0, false},
	} {
		if got, ok := maaSafeInt(x.in); got != x.want || ok != x.ok {
			t.Errorf("maaSafeInt(%v): %d %v", x.in, got, ok)
		}
	}
}

func TestL2EMaaTrustFreshCacheWithOnlyExpiredAnchors(t *testing.T) {
	iss := "https://x.attest.azure.net"
	store := CreateMemoryMaaKeyStateStore()
	const fetched = int64(10_000_000)
	err := store.Set(iss, MaaKeyState{V: 1, Issuer: iss, FetchedAtMs: fetched, Anchors: []MaaAnchorRecord{{
		Spki: strings.Repeat("a", 64), Kind: "self-signed", NotBeforeMs: 1_000_000, NotAfterMs: 2_000_000, FirstSeenMs: 1_000_000}}})
	if err != nil {
		t.Fatal(err)
	}
	trust, err := NewMaaKeyTrust(MaaKeyTrustOptions{Policy: MaaKeyPolicy{TrustedIssuers: []string{iss}}, Store: store,
		Fetch: func(string, int64, int64) (MaaFetchResponse, error) { return MaaFetchResponse{}, errors.New("down") }})
	if err != nil {
		t.Fatal(err)
	}
	r := trust.GetTrustAnchors(iss, fetched+1000, nil)
	if r.Ok || r.Code != MaaStaleExceeded || !strings.Contains(r.Reason, "every cached key has expired or been revoked") {
		t.Fatalf("a fresh cache with no live anchor falls through to a refresh, and a failed refresh has nothing to fall back on: %+v", r)
	}
}
