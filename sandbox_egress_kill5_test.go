package pca

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func p5eTunnelTemplate(port int) map[string]any {
	return map[string]any{"method": "GET", "scheme": "http", "host": "127.0.0.1", "port": jsNumber(float64(port)), "path": "/", "tunnel": true}
}

func p5eConnect(requestURI, host string) *http.Request {
	return &http.Request{Method: "CONNECT", Host: host, RequestURI: requestURI, Header: http.Header{}, Body: http.NoBody}
}

func TestP5xEgressDialDoesNotResolveIPLiterals(t *testing.T) {
	calls := 0
	px, _ := n4wEgressProxy(t, true, nil, func(o *EgressProxyOptions) {
		o.LookupHost = func(context.Context, string) ([]string, error) { calls++; return nil, nil }
	})
	c, _ := px.dial(context.Background(), "tcp", "127.0.0.1:1")
	if c != nil {
		c.Close()
	}
	if calls != 0 {
		t.Fatalf("an IP literal was resolved %d times", calls)
	}
}

func TestP5xEgressRefusalReceiptTruncatesTheRequestLine(t *testing.T) {
	px, log := n4wEgressProxy(t, false, nil, nil)
	targets := []string{"http://example.com/" + strings.Repeat("a", 300), "http://example.com/" + strings.Repeat("é", 300)}
	for i, target := range targets {
		rec := httptest.NewRecorder()
		px.ServeHTTP(rec, httptest.NewRequest("GET", target, nil))
		if rec.Code != 403 || len(log.Entries) != i+1 {
			t.Fatalf("status %d receipts %v", rec.Code, log.Entries)
		}
		subj, _ := log.Entries[i]["subject"].(map[string]any)
		got, _ := subj["resource"].(string)
		want := string([]rune("GET " + target)[:256])
		if got != want {
			t.Fatalf("target %d: resource has %d runes, want the first 256 of the request line", i, len([]rune(got)))
		}
	}
}

func TestP5xEgressDropsHopByHopResponseHeaders(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Proxy-Authenticate", "Basic realm=x")
		w.Header().Set("X-Up", "1")
	}))
	defer up.Close()
	port := l4bEgressPort(t, strings.TrimPrefix(up.URL, "http://"))
	px, _ := n4wEgressProxy(t, true, map[string]any{"method": "GET", "scheme": "http", "host": "127.0.0.1", "port": jsNumber(float64(port)), "path": "/h"}, nil)
	rec := httptest.NewRecorder()
	px.ServeHTTP(rec, httptest.NewRequest("GET", up.URL+"/h", nil))
	if rec.Header().Get("X-Up") != "1" || rec.Header().Get("Proxy-Authenticate") != "" {
		t.Fatalf("response headers %v", rec.Header())
	}
}

func TestP5xEgressRequestBuildFailureIsABadGateway(t *testing.T) {
	px, log := n4wEgressProxy(t, true, map[string]any{"method": "G@T", "scheme": "http", "host": "127.0.0.1", "port": jsNumber(9), "path": "/x"}, nil)
	req := httptest.NewRequest("GET", "http://127.0.0.1:9/x", nil)
	req.Method = "G@T"
	rec := httptest.NewRecorder()
	px.ServeHTTP(rec, req)
	if reason := n4wLastReason(t, log); rec.Code != 502 || !strings.HasPrefix(reason, "upstream:net/http: invalid method") {
		t.Fatalf("status %d reason %q", rec.Code, reason)
	}
}

func TestP5xEgressConnectRefusalAnswers403(t *testing.T) {
	px, log := n4wEgressProxy(t, true, nil, nil)
	rec := httptest.NewRecorder()
	px.ServeHTTP(rec, p5eConnect("127.0.0.1:9", "127.0.0.1:9"))
	if rec.Code != 403 || rec.Header().Get("Connection") != "close" {
		t.Fatalf("status %d headers %v", rec.Code, rec.Header())
	}
	if len(log.Entries) != 1 || log.Entries[0]["outcome"] != "refused" || log.Entries[0]["reason"] != "no_admission" {
		t.Fatalf("receipts %v", log.Entries)
	}
}

// The tunnel target is the request URI; only a request without one falls back to the Host header.
func TestP5xEgressConnectTargetSource(t *testing.T) {
	up := l4bEgressServe(t, func(c net.Conn) {})
	port := l4bEgressPort(t, up)
	for name, req := range map[string]*http.Request{
		"request uri": p5eConnect(up, "example.invalid:443"),
		"host header": p5eConnect("", up),
	} {
		px, log := n4wEgressProxy(t, true, p5eTunnelTemplate(port), nil)
		rec := httptest.NewRecorder()
		px.ServeHTTP(rec, req)
		if reason := n4wLastReason(t, log); rec.Code != 502 || reason != "upstream:no_hijack" || rec.Header().Get("Connection") != "close" {
			t.Fatalf("%s: status %d reason %q headers %v", name, rec.Code, reason, rec.Header())
		}
		if log.Entries[0]["outcome"] != "error" {
			t.Fatalf("%s: entry %v", name, log.Entries[0])
		}
	}
}

func TestP5xEgressConnectRefusesAPrivateLiteral(t *testing.T) {
	up := l4bEgressServe(t, func(c net.Conn) {})
	port := l4bEgressPort(t, up)
	px, log := n4wEgressProxy(t, false, p5eTunnelTemplate(port), nil)
	rec := httptest.NewRecorder()
	px.ServeHTTP(rec, p5eConnect(up, up))
	if reason := n4wLastReason(t, log); rec.Code != 502 || reason != "upstream:EACCES" || rec.Header().Get("Connection") != "close" {
		t.Fatalf("status %d reason %q headers %v", rec.Code, reason, rec.Header())
	}
}

func TestP5xEgressConnectUpstreamDialFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	px, log := n4wEgressProxy(t, true, p5eTunnelTemplate(l4bEgressPort(t, addr)), nil)
	rec := httptest.NewRecorder()
	px.ServeHTTP(rec, p5eConnect(addr, addr))
	reason := n4wLastReason(t, log)
	if rec.Code != 502 || !strings.HasPrefix(reason, "upstream:") || reason == "upstream:EACCES" || reason == "upstream:no_hijack" {
		t.Fatalf("status %d reason %q", rec.Code, reason)
	}
}
