package pca

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func l4bEgressPort(t *testing.T, addr string) int {
	t.Helper()
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, err := net.LookupPort("tcp", p)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// l4bEgressServe starts a loopback TCP server that runs handle on every connection.
func l4bEgressServe(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				handle(c)
			}()
		}
	}()
	return ln.Addr().String()
}

// l4bEgressTunnelProxy is a private-allowing proxy with one CONNECT admission to 127.0.0.1:port.
func l4bEgressTunnelProxy(t *testing.T, port int) string {
	t.Helper()
	pol := NewEgressPolicy(func() float64 { return 1 })
	egressTestAdmit(t, pol, map[string]any{"method": "GET", "scheme": "http", "host": "127.0.0.1", "port": jsNumber(float64(port)), "path": "/", "tunnel": true})
	log := NewSandboxReceiptLog(func() float64 { return 1 }, nil)
	px, err := NewEgressProxy(EgressProxyOptions{Policy: pol, Log: log, AllowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(px)
	t.Cleanup(s.Close)
	return strings.TrimPrefix(s.URL, "http://")
}

// l4bEgressConnect opens a CONNECT tunnel through the proxy; pipelined bytes are sent in the same write as the request.
func l4bEgressConnect(t *testing.T, proxy, target, pipelined string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n" + pipelined)); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil || line != "HTTP/1.1 200 Connection Established\r\n" {
		t.Fatalf("status line %q err %v", line, err)
	}
	if blank, err := br.ReadString('\n'); err != nil || blank != "\r\n" {
		t.Fatalf("blank line %q err %v", blank, err)
	}
	return c, br
}

// A tunnel carries bytes both ways without waiting for either side to close, and forwards bytes that arrived with the request.
func TestL4bEgressConnectTunnelsBothWays(t *testing.T) {
	up := l4bEgressServe(t, func(c net.Conn) { _, _ = io.Copy(c, c) })
	port := l4bEgressPort(t, up)
	c, br := l4bEgressConnect(t, l4bEgressTunnelProxy(t, port), up, "X")
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "Xping" {
		t.Fatalf("echo %q err %v", got, err)
	}
}

// The client's end of stream is passed on to the upstream (a half close), which then answers and closes.
func TestL4bEgressConnectPropagatesHalfClose(t *testing.T) {
	up := l4bEgressServe(t, func(c net.Conn) {
		data, _ := io.ReadAll(c)
		_, _ = c.Write([]byte("got:" + string(data)))
	})
	port := l4bEgressPort(t, up)
	c, br := l4bEgressConnect(t, l4bEgressTunnelProxy(t, port), up, "")
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	all, err := io.ReadAll(br)
	if err != nil || string(all) != "got:hello" {
		t.Fatalf("reply %q err %v", all, err)
	}
}

// A refused request is receipted with the request line as its resource.
func TestL4bEgressRefusalReceiptNamesTheRequest(t *testing.T) {
	px, log := egressTestProxy(t, true, map[string]any{"method": "GET", "scheme": "http", "host": "127.0.0.1", "port": jsNumber(9), "path": "/ok", "query": "q=1"})
	target := "http://127.0.0.1:9/other?q=1"
	if resp := egressTestGet(t, px, target); resp.StatusCode != 403 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if len(log.Entries) != 1 {
		t.Fatalf("receipts: %v", log.Entries)
	}
	subj, _ := log.Entries[0]["subject"].(map[string]any)
	if subj["resource"] != "GET "+target || subj["verb"] != "" || subj["op_id"] != "" {
		t.Fatalf("subject: %v", subj)
	}
}

// Request hop-by-hop headers are not forwarded, others are; the upstream status and headers come back.
func TestL4bEgressForwardsHeadersAndStatus(t *testing.T) {
	var seen http.Header
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		w.Header().Set("X-Up", "1")
		w.WriteHeader(418)
	}))
	defer up.Close()
	port := l4bEgressPort(t, strings.TrimPrefix(up.URL, "http://"))
	px, log := egressTestProxy(t, true, map[string]any{"method": "GET", "scheme": "http", "host": "127.0.0.1", "port": jsNumber(float64(port)), "path": "/h", "query": "q=1"})
	req, _ := http.NewRequest("GET", up.URL+"/h?q=1", nil)
	req.Header.Set("Proxy-Authorization", "Basic c2VjcmV0")
	req.Header.Set("X-Keep", "yes")
	pu, _ := url.Parse(px.URL)
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 418 || resp.Header.Get("X-Up") != "1" {
		t.Fatalf("response %d %v", resp.StatusCode, resp.Header)
	}
	if seen.Get("Proxy-Authorization") != "" || seen.Get("X-Keep") != "yes" {
		t.Fatalf("upstream saw %v", seen)
	}
	if len(log.Entries) != 1 || log.Entries[0]["reason"] != "status:418" {
		t.Fatalf("receipts: %v", log.Entries)
	}
}

// A body of exactly the limit is read in full (and then judged by the policy); one byte more is too large.
func TestL4bEgressBodyLimitBoundary(t *testing.T) {
	pol := NewEgressPolicy(func() float64 { return 1 })
	log := NewSandboxReceiptLog(func() float64 { return 1 }, nil)
	px, err := NewEgressProxy(EgressProxyOptions{Policy: pol, Log: log, MaxBodyBytes: 4})
	if err != nil {
		t.Fatal(err)
	}
	for body, want := range map[string]int{"abcd": 403, "abcde": 413} {
		rec := httptest.NewRecorder()
		px.ServeHTTP(rec, httptest.NewRequest("POST", "http://example.com/x", strings.NewReader(body)))
		if rec.Code != want {
			t.Fatalf("body %q: status %d", body, rec.Code)
		}
	}
}

// An admitted target that Go's URL parser rejects is a bad gateway with a bad_url receipt, never a crash.
func TestL4bEgressUnparseableAdmittedTarget(t *testing.T) {
	pol := NewEgressPolicy(func() float64 { return 1 })
	egressTestAdmit(t, pol, map[string]any{"method": "GET", "scheme": "http", "host": "127.0.0.1", "port": jsNumber(9), "path": "/%zz"})
	log := NewSandboxReceiptLog(func() float64 { return 1 }, nil)
	px, err := NewEgressProxy(EgressProxyOptions{Policy: pol, Log: log, AllowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	px.ServeHTTP(rec, httptest.NewRequest("GET", "http://127.0.0.1:9/%zz", nil))
	if rec.Code != 502 || len(log.Entries) != 1 || log.Entries[0]["reason"] != "upstream:bad_url" {
		t.Fatalf("status %d receipts %v", rec.Code, log.Entries)
	}
}

// With private addresses refused, one private address among the resolved ones refuses the lot, before any connect.
func TestL4bEgressDialRefusesAnyPrivateResolvedAddress(t *testing.T) {
	pol := NewEgressPolicy(func() float64 { return 1 })
	log := NewSandboxReceiptLog(func() float64 { return 1 }, nil)
	px, err := NewEgressProxy(EgressProxyOptions{Policy: pol, Log: log, UpstreamTimeout: 200 * time.Millisecond,
		LookupHost: func(context.Context, string) ([]string, error) { return []string{"127.0.0.1", "192.0.2.1"}, nil }})
	if err != nil {
		t.Fatal(err)
	}
	c, err := px.dial(context.Background(), "tcp", "mixed.test:80")
	if c != nil {
		c.Close()
	}
	if !errors.Is(err, errEgressPrivate) {
		t.Fatalf("got %v", err)
	}
}
