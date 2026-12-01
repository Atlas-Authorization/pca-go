package pca

import "testing"

// A guard built without a clock reads the system clock when a claim carries none.
func TestK11xGwMemoryReplayGuardSystemClock(t *testing.T) {
	g := GatewayMemoryReplayGuard(4, nil)
	if ok, err := g.Claim("a", 1e300, nil); !ok || err != nil {
		t.Fatalf("first claim: %v %v", ok, err)
	}
	if ok, err := g.Claim("a", 1e300, nil); ok || err != nil {
		t.Fatalf("a live claim is refused again: %v %v", ok, err)
	}
}

// A repeated required check names a missing revocation hook once.
func TestK11xGwMissingPolicyRepeatedRevocationCheck(t *testing.T) {
	o := &GatewayOptions{PolicyMode: "signature-only", ReplayGuard: GatewayMemoryReplayGuard(1, nil), RequireChecks: []string{"revocation", "revocation"}}
	if got := gwMissingPolicy(o); len(got) != 1 {
		t.Fatalf("want one entry, got %v", got)
	}
}
