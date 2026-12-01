package pca

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type n4wFailingBody struct{}

func (n4wFailingBody) Read([]byte) (int, error) { return 0, errors.New("broken body") }

func n4wEgressProxy(t *testing.T, allowPrivate bool, tmpl map[string]any, mut func(*EgressProxyOptions)) (*EgressProxy, *SandboxReceiptLog) {
	t.Helper()
	pol := NewEgressPolicy(func() float64 { return 1 })
	if tmpl != nil {
		egressTestAdmit(t, pol, tmpl)
	}
	log := NewSandboxReceiptLog(func() float64 { return 1 }, nil)
	o := EgressProxyOptions{Policy: pol, Log: log, AllowPrivate: allowPrivate, UpstreamTimeout: 2 * time.Second}
	if mut != nil {
		mut(&o)
	}
	px, err := NewEgressProxy(o)
	if err != nil {
		t.Fatal(err)
	}
	return px, log
}

func n4wCanceled(r *http.Request) *http.Request {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return r.WithContext(ctx)
}

func n4wLastReason(t *testing.T, log *SandboxReceiptLog) string {
	t.Helper()
	if len(log.Entries) != 1 {
		t.Fatalf("receipts: %v", log.Entries)
	}
	s, _ := log.Entries[0]["reason"].(string)
	return s
}

func TestN4wEgressProxyNeedsPolicyAndLog(t *testing.T) {
	pol := NewEgressPolicy(func() float64 { return 1 })
	log := NewSandboxReceiptLog(func() float64 { return 1 }, nil)
	for name, o := range map[string]EgressProxyOptions{"no policy": {Log: log}, "no log": {Policy: pol}, "neither": {}} {
		px, err := NewEgressProxy(o)
		if px != nil || err == nil || err.Error() != "egress proxy: policy and log are required" {
			t.Fatalf("%s: %v %v", name, px, err)
		}
	}
}

func TestN4wEgressDialErrors(t *testing.T) {
	boom := errors.New("lookup boom")
	px, _ := n4wEgressProxy(t, false, nil, func(o *EgressProxyOptions) {
		o.LookupHost = func(context.Context, string) ([]string, error) { return nil, boom }
	})
	if c, err := px.dial(context.Background(), "tcp", "no-port-here"); c != nil || err == nil {
		t.Fatalf("an address without a port: %v %v", c, err)
	}
	if c, err := px.dial(context.Background(), "tcp", "named.test:80"); c != nil || !errors.Is(err, boom) {
		t.Fatalf("a lookup error is the dial error: %v %v", c, err)
	}
	empty, _ := n4wEgressProxy(t, false, nil, func(o *EgressProxyOptions) {
		o.LookupHost = func(context.Context, string) ([]string, error) { return []string{}, nil }
	})
	if c, err := empty.dial(context.Background(), "tcp", "named.test:80"); c != nil || err == nil || err.Error() != "no address" {
		t.Fatalf("no addresses: %v %v", c, err)
	}
}

// With no resolver seam the system resolver is used: localhost resolves to a loopback address, which is refused.
func TestN4wEgressDialDefaultResolver(t *testing.T) {
	px, _ := n4wEgressProxy(t, false, nil, nil)
	c, err := px.dial(context.Background(), "tcp", "localhost:80")
	if c != nil {
		c.Close()
	}
	if !errors.Is(err, errEgressPrivate) {
		t.Fatalf("got %v", err)
	}
}

// A public resolved address passes the guard (the failure then comes from the connect, here a cancelled context), and a
// connect that fails everywhere is an error, never an empty success.
func TestN4wEgressDialConnectFailures(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	pub, _ := n4wEgressProxy(t, false, nil, func(o *EgressProxyOptions) {
		o.LookupHost = func(context.Context, string) ([]string, error) { return []string{"8.8.8.8"}, nil }
	})
	c, err := pub.dial(ctx, "tcp", "named.test:80")
	if c != nil {
		c.Close()
	}
	if err == nil || errors.Is(err, errEgressPrivate) {
		t.Fatalf("a public address is not refused as private: %v", err)
	}
	loop, _ := n4wEgressProxy(t, true, nil, nil)
	c, err = loop.dial(ctx, "tcp", "127.0.0.1:9")
	if c != nil {
		c.Close()
	}
	if c != nil || err == nil {
		t.Fatalf("a failed connect is an error: %v %v", c, err)
	}
}

func TestN4wEgressHelpers(t *testing.T) {
	if got := egressCode(errEgressPrivate); got != "EACCES" {
		t.Fatalf("private: %q", got)
	}
	if got := egressCode(fmt.Errorf("dial: %w", errEgressPrivate)); got != "EACCES" {
		t.Fatalf("wrapped private: %q", got)
	}
	if got := egressCode(context.DeadlineExceeded); got != "timeout" {
		t.Fatalf("deadline: %q", got)
	}
	if got := egressCode(errors.New(strings.Repeat("x", 80))); got != strings.Repeat("x", 56) {
		t.Fatalf("long text: %q", got)
	}
	if got := egressCode(errors.New("short")); got != "short" {
		t.Fatalf("short text: %q", got)
	}
	if got := egressText(nil); got != "" {
		t.Fatalf("nil: %#v", got)
	}
	if got := egressText("v"); got != "v" {
		t.Fatalf("value: %#v", got)
	}
}

// An admitted request's receipt carries the admission it spent.
func TestN4wEgressReceiptNamesTheAdmission(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer up.Close()
	port := l4bEgressPort(t, strings.TrimPrefix(up.URL, "http://"))
	px, log := n4wEgressProxy(t, true, map[string]any{"method": "GET", "scheme": "http", "host": "127.0.0.1", "port": jsNumber(float64(port)), "path": "/ok", "query": "q=1"}, nil)
	rec := httptest.NewRecorder()
	px.ServeHTTP(rec, httptest.NewRequest("GET", up.URL+"/ok?q=1", nil))
	if rec.Code != 204 {
		t.Fatalf("status %d", rec.Code)
	}
	if len(log.Entries) != 1 {
		t.Fatalf("receipts: %v", log.Entries)
	}
	digest, err := HashCanonical(map[string]any{"q": "1"})
	if err != nil {
		t.Fatal(err)
	}
	subj, _ := log.Entries[0]["subject"].(map[string]any)
	if subj["op_id"] != "op1" || subj["verb"] != "http.get" || subj["resource"] != "upstream" || subj["params_digest"] != digest {
		t.Fatalf("subject: %v", subj)
	}
	if log.Entries[0]["outcome"] != "ok" || log.Entries[0]["reason"] != "status:204" {
		t.Fatalf("entry: %v", log.Entries[0])
	}
}

func TestN4wEgressDenyAnswersJSON(t *testing.T) {
	px, _ := n4wEgressProxy(t, false, nil, nil)
	rec := httptest.NewRecorder()
	px.ServeHTTP(rec, httptest.NewRequest("GET", "http://example.com/x", nil))
	if rec.Code != 403 || rec.Header().Get("content-type") != "application/json" || !strings.Contains(rec.Body.String(), `"error":"egress_denied"`) {
		t.Fatalf("%d %v %q", rec.Code, rec.Header(), rec.Body.String())
	}
}

func TestN4wEgressUnreadableBody(t *testing.T) {
	px, log := n4wEgressProxy(t, false, nil, nil)
	rec := httptest.NewRecorder()
	px.ServeHTTP(rec, httptest.NewRequest("POST", "http://example.com/x", n4wFailingBody{}))
	if rec.Code != 400 || n4wLastReason(t, log) != "body_unreadable" {
		t.Fatalf("status %d receipts %v", rec.Code, log.Entries)
	}
}

// A private IP literal is refused before any request is built or sent: a cancelled request still reports the refusal.
func TestN4wEgressPrivateLiteralRefusedUpFront(t *testing.T) {
	px, log := n4wEgressProxy(t, false, map[string]any{"method": "GET", "scheme": "http", "host": "127.0.0.1", "port": jsNumber(9), "path": "/x"}, nil)
	rec := httptest.NewRecorder()
	px.ServeHTTP(rec, n4wCanceled(httptest.NewRequest("GET", "http://127.0.0.1:9/x", nil)))
	if rec.Code != 502 || n4wLastReason(t, log) != "upstream:EACCES" {
		t.Fatalf("status %d receipts %v", rec.Code, log.Entries)
	}
}

// A transport failure is a bad gateway with an upstream receipt.
func TestN4wEgressTransportFailure(t *testing.T) {
	px, log := n4wEgressProxy(t, true, map[string]any{"method": "GET", "scheme": "http", "host": "127.0.0.1", "port": jsNumber(9), "path": "/x"}, nil)
	rec := httptest.NewRecorder()
	px.ServeHTTP(rec, n4wCanceled(httptest.NewRequest("GET", "http://127.0.0.1:9/x", nil)))
	reason := n4wLastReason(t, log)
	if rec.Code != 502 || !strings.HasPrefix(reason, "upstream:") || reason == "upstream:EACCES" {
		t.Fatalf("status %d reason %q", rec.Code, reason)
	}
}

// A host name is not an IP literal: it goes through the resolver (which here fails), not the up-front private check.
func TestN4wEgressHostNameIsResolved(t *testing.T) {
	calls := 0
	px, log := n4wEgressProxy(t, false, map[string]any{"method": "GET", "scheme": "http", "host": "named.test", "port": jsNumber(8080), "path": "/x"},
		func(o *EgressProxyOptions) {
			o.LookupHost = func(context.Context, string) ([]string, error) { calls++; return nil, errors.New("lookup failed") }
		})
	rec := httptest.NewRecorder()
	px.ServeHTTP(rec, httptest.NewRequest("GET", "http://named.test:8080/x", nil))
	reason := n4wLastReason(t, log)
	if rec.Code != 502 || calls < 1 || !strings.HasPrefix(reason, "upstream:") || reason == "upstream:EACCES" {
		t.Fatalf("status %d calls %d reason %q", rec.Code, calls, reason)
	}
}
