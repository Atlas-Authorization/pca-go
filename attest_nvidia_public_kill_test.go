package pca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"
)

// nvPubKillCert is a throwaway self-signed certificate (its own issuer) with a real P-256 key.
func nvPubKillCert(t *testing.T) *NodeCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "kill"}, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(4000000000, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseNodeCert(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type nvPubKillRT func(*http.Request) (*http.Response, error)

func (f nvPubKillRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type nvPubKillBody struct {
	r      io.Reader
	closed *bool
}

func (b nvPubKillBody) Read(p []byte) (int, error) { return b.r.Read(p) }
func (b nvPubKillBody) Close() error {
	*b.closed = true
	return nil
}

type nvPubKillZeros struct{}

func (nvPubKillZeros) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

type nvPubKillFailing struct{ sent bool }

func (f *nvPubKillFailing) Read(p []byte) (int, error) {
	if f.sent {
		return 0, errors.New("boom")
	}
	f.sent = true
	return copy(p, "abc"), nil
}

// nvPubKillUseClient swaps the client behind the default transport helper and returns the restore function.
func nvPubKillUseClient(rt nvPubKillRT) func() {
	old := http.DefaultClient
	http.DefaultClient = &http.Client{Transport: rt}
	return func() { http.DefaultClient = old }
}

func nvPubKillResp(status int, body io.Reader, closed *bool) *http.Response {
	return &http.Response{StatusCode: status, Body: nvPubKillBody{body, closed}, Header: http.Header{}}
}

func TestNvidiaPublicKillHttpFetchHeadersAndBody(t *testing.T) {
	var gotCT []string
	var closed bool
	defer nvPubKillUseClient(func(r *http.Request) (*http.Response, error) {
		gotCT = r.Header["Content-Type"]
		return nvPubKillResp(201, strings.NewReader("hello"), &closed), nil
	})()
	status, body, err := httpNvidiaFetch("POST", "http://example.invalid/x", "application/ocsp-request", []byte("req"))
	if err != nil || status != 201 || string(body) != "hello" {
		t.Fatalf("fetch: %d %q %v", status, body, err)
	}
	if len(gotCT) != 1 || gotCT[0] != "application/ocsp-request" {
		t.Fatalf("content type: %q", gotCT)
	}
	if !closed {
		t.Fatalf("the response body must be closed")
	}
	closed = false
	if _, _, err := httpNvidiaFetch("GET", "http://example.invalid/x", "", nil); err != nil {
		t.Fatal(err)
	}
	if gotCT != nil {
		t.Fatalf("no content type header without a content type: %q", gotCT)
	}
}

func TestNvidiaPublicKillHttpFetchErrors(t *testing.T) {
	status, body, err := httpNvidiaFetch("BAD METHOD", "http://example.invalid/x", "", nil)
	if err == nil || status != 0 || body != nil {
		t.Fatalf("bad method: %d %q %v", status, body, err)
	}
	defer nvPubKillUseClient(func(*http.Request) (*http.Response, error) { return nil, errors.New("down") })()
	status, body, err = httpNvidiaFetch("GET", "http://example.invalid/x", "", nil)
	if err == nil || status != 0 || body != nil {
		t.Fatalf("transport error: %d %q %v", status, body, err)
	}
}

func TestNvidiaPublicKillHttpFetchBodyLimitAndReadError(t *testing.T) {
	var closed bool
	restore := nvPubKillUseClient(func(*http.Request) (*http.Response, error) {
		return nvPubKillResp(200, nvPubKillZeros{}, &closed), nil
	})
	_, body, err := httpNvidiaFetch("GET", "http://example.invalid/x", "", nil)
	restore()
	if err != nil || len(body) != 16<<20 {
		t.Fatalf("the body is limited to 16 MiB: %d %v", len(body), err)
	}
	defer nvPubKillUseClient(func(*http.Request) (*http.Response, error) {
		return nvPubKillResp(200, &nvPubKillFailing{}, &closed), nil
	})()
	if _, _, err := httpNvidiaFetch("GET", "http://example.invalid/x", "", nil); err == nil || err.Error() != "boom" {
		t.Fatalf("a body read error is returned: %v", err)
	}
}

func TestNvidiaPublicKillBuildOcspRequestIssuerKeyError(t *testing.T) {
	bad := &NodeCert{c: &attCert{}}
	if b, err := BuildNvidiaOcspRequest(bad, bad, NvidiaOcspRequestOptions{}); err == nil || b != nil {
		t.Fatalf("an issuer without a key is refused: %x %v", b, err)
	}
}

func nvPubKillStatusFetch(status int, body string) NvidiaFetch {
	return func(string, string, string, []byte) (int, []byte, error) { return status, []byte(body), nil }
}

func TestNvidiaPublicKillStatusBounds(t *testing.T) {
	for _, c := range []struct {
		status int
		ok     bool
	}{{199, false}, {200, true}, {299, true}, {300, false}} {
		_, err := FetchNvidiaRim("abc", NvidiaRimFetchOptions{Fetch: nvPubKillStatusFetch(c.status, `{"rim":"aGk="}`)})
		if (err == nil) != c.ok {
			t.Fatalf("rim status %d: %v", c.status, err)
		}
		_, err = FetchNvidiaCrl("http://example.invalid/c", nvPubKillStatusFetch(c.status, "x"))
		if (err == nil) != c.ok {
			t.Fatalf("crl status %d: %v", c.status, err)
		}
		_, _, err = FetchNvidiaOcsp(nvPubKillCert(t), nvPubKillCert(t), NvidiaOcspFetchOptions{Fetch: nvPubKillStatusFetch(c.status, "x")})
		if (err == nil) != c.ok {
			t.Fatalf("ocsp status %d: %v", c.status, err)
		}
	}
}

func TestNvidiaPublicKillDefaultTransports(t *testing.T) {
	var closed bool
	var methods []string
	defer nvPubKillUseClient(func(r *http.Request) (*http.Response, error) {
		methods = append(methods, r.Method)
		return nvPubKillResp(200, strings.NewReader(`{"rim":"aGk="}`), &closed), nil
	})()
	base := "http://example.invalid/"
	if xml, err := FetchNvidiaRim("abc", NvidiaRimFetchOptions{BaseURL: &base}); err != nil || xml != "hi" {
		t.Fatalf("rim: %q %v", xml, err)
	}
	if b, err := FetchNvidiaCrl("http://example.invalid/c", nil); err != nil || string(b) != `{"rim":"aGk="}` {
		t.Fatalf("crl: %q %v", b, err)
	}
	url := "http://example.invalid/o"
	req, resp, err := FetchNvidiaOcsp(nvPubKillCert(t), nvPubKillCert(t), NvidiaOcspFetchOptions{URL: &url})
	if err != nil || len(req) == 0 || string(resp) != `{"rim":"aGk="}` {
		t.Fatalf("ocsp: %x %q %v", req, resp, err)
	}
	if strings.Join(methods, ",") != "GET,GET,POST" {
		t.Fatalf("methods: %v", methods)
	}
}

func TestNvidiaPublicKillOcspRequestBuildError(t *testing.T) {
	bad := &NodeCert{c: &attCert{}}
	calls := 0
	f := func(string, string, string, []byte) (int, []byte, error) { calls++; return 200, nil, nil }
	if req, resp, err := FetchNvidiaOcsp(bad, bad, NvidiaOcspFetchOptions{Fetch: f}); err == nil || req != nil || resp != nil || calls != 0 {
		t.Fatalf("a request that cannot be built is not sent: %v %v", err, calls)
	}
}
