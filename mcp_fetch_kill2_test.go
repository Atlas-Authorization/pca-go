package pca

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func n1xMcpOK() mcpKillRT {
	return func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	}
}

// mcp_fetch.go: a tools/call without a string tool name is not a tool call: the mapping and the proof are skipped.
func TestN1xMcpFetchNamelessCallPassesThrough(t *testing.T) {
	for _, body := range []string{`{"method":"tools/call","params":{}}`, `{"method":"tools/call","params":{"name":5}}`} {
		mapped := false
		mapping := func(string, map[string]any) (string, string, bool) { mapped = true; return "stripe.refund", "charge:1", true }
		var hdr http.Header
		next := mcpKillRT(func(r *http.Request) (*http.Response, error) { hdr = r.Header.Clone(); return n1xMcpOK()(r) })
		rt, _ := McpPcaFetch(mcpKillAgent(t, "a"), mapping, "", next)
		if _, err := mcpKillPost(rt, body); err != nil {
			t.Fatal(err)
		}
		if mapped || hdr.Get(PCAHeader) != "" {
			t.Errorf("%s: mapped=%v header=%q", body, mapped, hdr.Get(PCAHeader))
		}
	}
}

// mcp_fetch.go RoundTrip: the inbound request body is closed once read, and a body that cannot be read fails the request.
func TestN1xMcpFetchRequestBody(t *testing.T) {
	rt, _ := McpPcaFetch(mcpKillAgent(t, "a"), mcpKillMapping(nil), "", n1xMcpOK())
	closed := false
	req, _ := http.NewRequest("POST", "http://x/mcp", nil)
	req.Body = mcpKillBody{strings.NewReader(mcpKillCall), &closed}
	if _, err := rt.RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	if !closed {
		t.Fatal("the inbound request body was not closed")
	}
	nextCalled := false
	rt2, _ := McpPcaFetch(mcpKillAgent(t, "a"), mcpKillMapping(nil), "", mcpKillRT(func(r *http.Request) (*http.Response, error) {
		nextCalled = true
		return n1xMcpOK()(r)
	}))
	bad, _ := http.NewRequest("POST", "http://x/mcp", nil)
	bad.Body = io.NopCloser(mcpKillErrReader{})
	if res, err := rt2.RoundTrip(bad); err == nil || res != nil || nextCalled {
		t.Fatalf("res=%v err=%v nextCalled=%v", res, err, nextCalled)
	}
}

// mcp_fetch.go RoundTrip: an error from the next transport is returned as is.
func TestN1xMcpFetchNextError(t *testing.T) {
	boom := errors.New("boom")
	rt, _ := McpPcaFetch(mcpKillAgent(t, "a"), mcpKillMapping(nil), "", mcpKillRT(func(*http.Request) (*http.Response, error) { return nil, boom }))
	if res, err := mcpKillPost(rt, mcpKillCall); res != nil || err != boom {
		t.Fatalf("res=%v err=%v", res, err)
	}
}
