package pca

import "testing"

func TestP3xDetectorPolicyMaxAgeUpperBound(t *testing.T) {
	mk := func(age float64) map[string]any {
		return map[string]any{"detectors": []any{map[string]any{"id": "gw", "keys": []any{map[string]any{"pk": "k"}}, "on_suspicious": "deny", "max_age_ms": jsNumber(age)}}}
	}
	if e := DetectorPolicyError(mk(86_400_000)); e != "" {
		t.Fatalf("86400000 refused: %s", e)
	}
	if e := DetectorPolicyError(mk(86_400_001)); e != "detector 'gw': max_age_ms must be 1..86400000" {
		t.Fatalf("86400001: %q", e)
	}
	if e := DetectorPolicyError(mk(1)); e != "" {
		t.Fatalf("1 refused: %s", e)
	}
	if e := DetectorPolicyError(mk(0)); e == "" {
		t.Fatal("0 accepted")
	}
}
