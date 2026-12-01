package pca

import (
	"net"
	"net/http/httptest"
	"strings"
	"testing"
)

type k1xNetErr struct{ timeout bool }

func (e k1xNetErr) Error() string   { return "k1x net failure" }
func (e k1xNetErr) Timeout() bool   { return e.timeout }
func (e k1xNetErr) Temporary() bool { return false }

var _ net.Error = k1xNetErr{}

// Only a net error that timed out is the code "timeout"; any other keeps its text.
func TestK1xEgressCodeNetErrors(t *testing.T) {
	if got := egressCode(k1xNetErr{timeout: true}); got != "timeout" {
		t.Errorf("timeout: %q", got)
	}
	if got := egressCode(k1xNetErr{}); got != "k1x net failure" {
		t.Errorf("non-timeout: %q", got)
	}
}

// An admitted https target is a valid upstream: the failure is the dial, not a bad url.
func TestK1xEgressHTTPSTargetIsNotABadURL(t *testing.T) {
	px, log := n4wEgressProxy(t, true, map[string]any{"method": "GET", "scheme": "https", "host": "127.0.0.1", "port": jsNumber(1), "path": "/x"}, nil)
	rec := httptest.NewRecorder()
	px.ServeHTTP(rec, httptest.NewRequest("GET", "https://127.0.0.1:1/x", nil))
	reason := n4wLastReason(t, log)
	if rec.Code != 502 || !strings.HasPrefix(reason, "upstream:") || reason == "upstream:bad_url" {
		t.Fatalf("status %d reason %q", rec.Code, reason)
	}
}
