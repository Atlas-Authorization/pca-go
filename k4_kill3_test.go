package pca

import (
	"encoding/json"
	"testing"
)

func TestP1xGrantedPermissionExpiryNegativeZeroIsMalformed(t *testing.T) {
	allowed := []string{g11Mgr}
	for ts, want := range map[string]string{"0": "", "-0": "expiry_malformed"} {
		g, s, r := g11Perm(nil, false)
		r["rules"] = []any{map[string]any{"type": "expiry", "data": map[string]any{"timestamp": json.Number(ts)}}}
		if got := VerifyGrantedPermission(g, s, r, allowed, nil); got != want {
			t.Errorf("timestamp %s: %q want %q", ts, got, want)
		}
	}
}
