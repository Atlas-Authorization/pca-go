package pca

import (
	"strings"
	"testing"
)

func TestM2xAcpWithinClaimsRefusesAMalformedToken(t *testing.T) {
	r, err := AcpStripeSptWithinClaims(map[string]any{}, map[string]any{"amount": 10.0, "currency": "usd", "exp": 200000.0})
	if err != nil || r["ok"] != false {
		t.Fatalf("%v %v", r, err)
	}
	if reason, _ := r["reason"].(string); !strings.HasPrefix(reason, "malformed token: ") {
		t.Fatalf("%v", r)
	}
}
