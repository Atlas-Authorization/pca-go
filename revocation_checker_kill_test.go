package pca

import (
	"testing"
	"time"
)

func TestKillRevocationCheckerPolicyValidationAndClock(t *testing.T) {
	zero := 0.0
	if chk, err := CreateRevocationChecker(RevocationCheckerOptions{Policy: RevocationStalenessPolicy{MaxRevocationAgeMs: &zero}}); err == nil || chk != nil {
		t.Fatalf("an invalid policy must be refused: %v", err)
	}
	maxAge := 1000.0
	issued := 5000.0
	opts := RevocationCheckerOptions{
		Policy:             RevocationStalenessPolicy{MaxRevocationAgeMs: &maxAge},
		Root:               func(RevocationCheckContext) string { return "r" },
		RootIssuedAt:       func(RevocationCheckContext) *float64 { return &issued },
		ReversibilityClass: func(RevocationCheckContext) string { return "costly" },
	}
	chk, err := CreateRevocationChecker(opts)
	if err != nil || chk == nil {
		t.Fatalf("a valid policy must build: %v", err)
	}
	at := func(ms int64) RevocationCheckContext { return RevocationCheckContext{PCActn: map[string]any{}, NowEpoch: &ms} }
	if r := chk(at(5500)); !r.Enforced || !r.OK {
		t.Fatalf("a root 500 ms old is fresh under a 1000 ms window: %+v", r)
	}
	if r := chk(at(7000)); !r.Enforced || r.OK || r.Reason == "" {
		t.Fatalf("a root 2000 ms old is stale: %+v", r)
	}
	// without a supplied clock the real clock is used
	now := float64(time.Now().UnixMilli())
	opts.RootIssuedAt = func(RevocationCheckContext) *float64 { return &now }
	chk, _ = CreateRevocationChecker(opts)
	if r := chk(RevocationCheckContext{PCActn: map[string]any{}}); !r.OK {
		t.Fatalf("the real clock must see a just-issued root as fresh: %+v", r)
	}
}
