package pca

import (
	"strings"
	"testing"
)

// A stored first record that cannot be compared with the replayed one is an error, not a conflict.
func TestK2xBondCommitReplayComparisonErrorSurfaces(t *testing.T) {
	d := bdocEmpty()
	d.bondOrder = []string{"c"}
	d.bonds["c"] = map[string]any{"claimId": "c", "depositor": "d", "amount": 5.0, "status": "open", "records": []any{map[string]any{"claimId": "c", "split": make(chan int)}}}
	out, err := bdocCommit(d, bskPlan("none", "open", 5, 5), 1)
	if err == nil || out != nil {
		t.Fatalf("got %v %v", out, err)
	}
}

// A store failure keeps its own message.
func TestK2xBondSblGuardKeepsMessage(t *testing.T) {
	err := sblGuard(errorString("boom"))
	bskCode(t, err, "store_unavailable")
	if !strings.Contains(err.Error(), "boom") || strings.Contains(err.Error(), "store failed") {
		t.Fatalf("got %q", err.Error())
	}
}

type errorString string

func (e errorString) Error() string { return string(e) }

// A claim that cannot be hashed fails the challenge gate with the hashing error, not a claim mismatch.
func TestK2xBondChallengeGateSurfacesDigestError(t *testing.T) {
	bond := map[string]any{"claimId": "c1", "window": map[string]any{"claimDigest": "zzz"}}
	err := sblChallengeGate(map[string]any{"x": make(chan int)})(bond, 1)
	if err == nil || !strings.Contains(err.Error(), "no stable encoding") {
		t.Fatalf("got %v", err)
	}
}
