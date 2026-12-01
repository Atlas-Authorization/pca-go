package pca

import (
	"strings"
	"testing"
	"time"
)

func TestP7xRefreshTokensNeedsItsUrlVariables(t *testing.T) {
	m := lane1ConnManifest()
	m["tokenUrl"] = "https://{tenant}.acme.example/token"
	m["requiredVars"] = []any{"tenant"}
	m["refresh"] = map[string]any{"mode": "refresh_token"}
	reg := NewProviderRegistry()
	if _, err := reg.Register(m, RegisterOptions{}); err != nil {
		t.Fatalf("precondition: %v", err)
	}
	fetched := false
	fetch := func(string, map[string]any) (*ConnectResponse, error) { fetched = true; return nil, nil }
	out, err := RefreshTokens(TokenExchangeArgs{ProviderID: "acme", RefreshToken: "r", Registry: reg, Fetch: fetch})
	if err == nil || out != nil || !strings.Contains(err.Error(), "missing URL variable '{tenant}'") || fetched {
		t.Fatalf("%v %v fetched=%t", out, err, fetched)
	}
}

func TestP7xConnNowHonoursAGivenClock(t *testing.T) {
	x := 12345.0
	if got := connNow(&x); got != 12345 {
		t.Errorf("a given clock is used: %v", got)
	}
	before := float64(time.Now().UnixMilli())
	got := connNow(nil)
	after := float64(time.Now().UnixMilli())
	if got < before || got > after {
		t.Errorf("no clock means the wall clock: %v not in [%v, %v]", got, before, after)
	}
}
