package pca

import "testing"

// A state that digests differently is refused even when the policy it would adapt to is the same one (both saturate the step-up rate).
func TestImmuneK8xTighteningStateDigestIsBinding(t *testing.T) {
	seed := make([]byte, 32)
	seed[0] = 7
	key, err := KeyPairFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	base := immuneKillBase(2, 0.3, 0.6)
	p, err := IssueTighteningProposal(base, immuneKillState(10, 0, 0, 0, 0, 0), jsNumber(1), jsNumber(1000), seed)
	if err != nil {
		t.Fatal(err)
	}
	opts := func() map[string]any {
		return map[string]any{"guardian": key.Public, "lastEpoch": jsNumber(0), "now": jsNumber(2000), "maxAgeMs": jsNumber(5000)}
	}
	o := opts()
	o["state"] = immuneKillState(10, 0, 0, 0, 0, 0)
	if r := ApplyTightening(base, p, o); r["ok"] != true {
		t.Fatalf("the state it was issued for: %v", r)
	}
	o["state"] = immuneKillState(20, 0, 0, 0, 0, 0)
	if r := ApplyTightening(base, p, o); r["ok"] != false || r["reason"] != "state-mismatch" {
		t.Fatalf("a different state with the same adaptation: %v", r)
	}
}
