package pca

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestP6xSiemISOBeforeTheFirstCivilCycle(t *testing.T) {
	// z = -146097 is the first day of a 400-year era boundary below zero: 0400 BC, 1 March
	if got, want := siemISO(float64(-865565*int64(86400000))), "-000400-03-01T00:00:00.000Z"; got != want {
		t.Fatalf("%q want %q", got, want)
	}
	if got, want := siemISO(float64(-865565*int64(86400000)-1)), "-000400-02-29T23:59:59.999Z"; got != want {
		t.Fatalf("%q want %q", got, want)
	}
}

func TestP6xSiemSliceKeepsAWholeStringVerbatim(t *testing.T) {
	// no re-encoding when nothing is cut: an invalid byte survives
	if got := siemSlice("a\xff", 2); got != "a\xff" {
		t.Fatalf("%q", got)
	}
}

func TestP6xSiemQuoteStrayContinuationByte(t *testing.T) {
	var sb strings.Builder
	siemQuote(&sb, "\x80")
	if sb.String() != "\"�\"" {
		t.Fatalf("%q", sb.String())
	}
}

func TestP6xSiemScrubErrorLength(t *testing.T) {
	exact := strings.Repeat("ab ", 100)
	if got := SiemScrubError(exact); got != exact {
		t.Fatalf("a 300-unit message is kept whole: %q", got)
	}
	if got := SiemScrubError(exact + "x"); got != exact+"..." {
		t.Fatalf("a 301-unit message is cut to 300: %q", got)
	}
}

func TestP6xSiemNormalizeProofDigestAndSession(t *testing.T) {
	n, err := siemNormalize(map[string]any{}, SiemSerializeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if n.proofDigest != "(undigestible)" {
		t.Fatalf("no proof, no digest: %q", n.proofDigest)
	}
	if n.session != n.grantRef || n.grantRef != "(none)" {
		t.Fatalf("session %q grant %q", n.session, n.grantRef)
	}
	for name, s := range map[string]any{"empty": "", "not text": 5.0} {
		n, _ = siemNormalize(map[string]any{"session": s}, SiemSerializeOptions{})
		if n.session != "(none)" {
			t.Errorf("%s: session %q", name, n.session)
		}
	}
	if n, _ = siemNormalize(map[string]any{"session": "s-1"}, SiemSerializeOptions{}); n.session != "s-1" {
		t.Fatalf("session %q", n.session)
	}
}

func TestP6xSiemHTTPSubMillisecondTimeoutApplies(t *testing.T) {
	hang := func(ctx context.Context, url string, in SiemFetchInit) (SiemFetchResponse, error) {
		<-ctx.Done()
		return SiemFetchResponse{}, ctx.Err()
	}
	ms := 0.5
	start := time.Now()
	res := n2zHTTPSink(hang, &ms).Deliver(n2zEvents)
	if res.OK || res.Error == nil || *res.Error != "delivery timed out" {
		t.Fatalf("%+v", res)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("a 0.5 ms timeout was ignored: %v", time.Since(start))
	}
}

func TestP6xSiemHTTPRequestContextEndsWithTheDelivery(t *testing.T) {
	var got context.Context
	fetch := func(ctx context.Context, url string, in SiemFetchInit) (SiemFetchResponse, error) {
		got = ctx
		return SiemFetchResponse{OK: true, Status: 200}, nil
	}
	if res := n2zHTTPSink(fetch, nil).Deliver(n2zEvents); !res.OK {
		t.Fatalf("%+v", res)
	}
	if got == nil || got.Err() == nil {
		t.Fatal("the request context is cancelled once the delivery is over")
	}
}

type p6xSeen struct {
	mu     sync.Mutex
	method string
	header string
	body   string
	status int
}

func TestP6xSiemDefaultFetch(t *testing.T) {
	var seen p6xSeen
	seen.status = http.StatusNoContent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := new(strings.Builder)
		buf := make([]byte, 64)
		for {
			n, err := r.Body.Read(buf)
			b.Write(buf[:n])
			if err != nil {
				break
			}
		}
		seen.mu.Lock()
		seen.method, seen.header, seen.body = r.Method, r.Header.Get("X-K"), b.String()
		code := seen.status
		seen.mu.Unlock()
		w.WriteHeader(code)
	}))
	resp, err := siemDefaultFetch(context.Background(), srv.URL, SiemFetchInit{Method: "POST", Headers: map[string]string{"x-k": "v"}, Body: "payload"})
	if err != nil || !resp.OK || resp.Status != 204 || resp.StatusText != "No Content" {
		t.Fatalf("%+v %v", resp, err)
	}
	seen.mu.Lock()
	method, header, body := seen.method, seen.header, seen.body
	seen.status = http.StatusInternalServerError
	seen.mu.Unlock()
	if method != "POST" || header != "v" || body != "payload" {
		t.Fatalf("the server saw %q %q %q", method, header, body)
	}
	resp, err = siemDefaultFetch(context.Background(), srv.URL, SiemFetchInit{Method: "POST"})
	if err != nil || resp.OK || resp.Status != 500 || resp.StatusText != "Internal Server Error" {
		t.Fatalf("%+v %v", resp, err)
	}
	srv.Close()
	if resp, err = siemDefaultFetch(context.Background(), srv.URL, SiemFetchInit{Method: "POST"}); err == nil || resp.OK {
		t.Fatalf("a closed server is a transport error: %+v %v", resp, err)
	}
	if resp, err = siemDefaultFetch(context.Background(), "http://example.invalid/", SiemFetchInit{Method: "bad method"}); err == nil || resp.OK || resp.Status != 0 {
		t.Fatalf("an invalid method is refused before any request: %+v %v", resp, err)
	}
}
