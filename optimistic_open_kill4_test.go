package pca

import (
	"math"
	"testing"
)

func TestP2xValidateWindowSkewBoundaryIsInclusive(t *testing.T) {
	p := ChallengeWindowPolicy{MinWindowMs: 10, MaxWindowMs: 100, MaxSkewMs: 5}
	if got := ValidateWindow(1005, 50, 1000, p); got != "" {
		t.Fatalf("exactly the skew: %q", got)
	}
	if got := ValidateWindow(995, 50, 1000, p); got != "" {
		t.Fatalf("exactly the skew, early: %q", got)
	}
	if got := ValidateWindow(1006, 50, 1000, p); got != "issued_at is outside the allowed skew of server time" {
		t.Fatalf("past the skew: %q", got)
	}
}

func TestP2xOpenOptimisticUsesTheGivenWindowPolicy(t *testing.T) {
	signer := killFixKey("p2x-optimistic")
	now, win := 1000.0, 50.0
	pc := map[string]any{"action": map[string]any{}}
	o := OpenOptimisticOptions{BondRef: "b", ClaimedR: 1, ServerNow: &now, ChallengeWindowMs: &win}
	if _, err := OpenOptimistic(pc, o, signer); err == nil || err.Error() != "openOptimistic: challenge window is below the minimum" {
		t.Fatalf("the default policy refuses a 50 ms window: %v", err)
	}
	o.WindowPolicy = &ChallengeWindowPolicy{MinWindowMs: 10, MaxWindowMs: 100, MaxSkewMs: 5}
	body, err := OpenOptimistic(pc, o, signer)
	if err != nil || body["challenge_window_ms"] != jsNumber(50) {
		t.Fatalf("%v %v", body, err)
	}
}

func TestP2xOpenOptimisticReturnsCanonicalisationErrors(t *testing.T) {
	signer := killFixKey("p2x-optimistic")
	now := 1000.0
	body, err := OpenOptimistic(map[string]any{"action": map[string]any{}, "x": math.NaN()}, OpenOptimisticOptions{ServerNow: &now}, signer)
	if err == nil || body != nil {
		t.Fatalf("an uncanonicalizable proof must be refused: %v %v", body, err)
	}
	body, err = OpenOptimistic(map[string]any{"action": map[string]any{}}, OpenOptimisticOptions{ServerNow: &now, ClaimedR: 1e300}, signer)
	if err == nil || body != nil {
		t.Fatalf("an uncanonicalizable claim must be refused: %v %v", body, err)
	}
}
