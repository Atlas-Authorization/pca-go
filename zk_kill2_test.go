package pca

import (
	"crypto/sha256"
	"encoding/json"
	"math"
	"testing"
)

// An action that cannot be canonicalised has no commitment: the statement is refused, never signed over an empty commitment.
func TestP8xProveRefusesAnActionWithoutACommitment(t *testing.T) {
	seed := sha256.Sum256([]byte("p8x zk prove"))
	prover, err := CreateAttestedComplianceProver(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	decide := l5gSnap(0.4, 0, "read")
	decide["grant"] = l5gGrant()
	good := map[string]any{"action": map[string]any{"verb": "read", "resource": "r"}}
	if _, err := prover.Prove(ZkProveOpts{PCActn: good, DecideInput: decide, IssuedAt: 1000, ExpiresAt: 2000}); err != nil {
		t.Fatalf("precondition: the action must be provable: %v", err)
	}
	bad := map[string]any{"action": map[string]any{"verb": "read", "resource": math.NaN()}}
	st, err := prover.Prove(ZkProveOpts{PCActn: bad, DecideInput: decide, IssuedAt: 1000, ExpiresAt: 2000})
	if err == nil || st != nil {
		t.Fatalf("got %v %v", st, err)
	}
}

// The verifier's clock skew: a negative, NaN or infinite value is no tolerance at all; a fractional one is honoured exactly.
func TestP8xVerifierClockSkewNormalisation(t *testing.T) {
	seed := sha256.Sum256([]byte("p8x zk skew"))
	prover, err := CreateAttestedComplianceProver(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	pcactn := map[string]any{"action": map[string]any{"verb": "read", "resource": "doc:1"}, "plan": map[string]any{"root": "plan-root"}}
	actionCommit, _ := ActionCommitment(pcactn)
	run := func(skew float64, now int64, issued string) ZkHookResult {
		v, err := CreateZkVerifier(ZkVerifierOpts{TrustedProverKeys: []string{prover.PublicKey}, PolicyCommitments: []string{"pc"},
			ClockSkewMs: skew, Now: func() int64 { return now }})
		if err != nil {
			t.Fatal(err)
		}
		st := map[string]any{"v": json.Number("1"), "mode": "attested-vm", "action_commit": actionCommit, "policy_commit": "pc", "plan_commit": "plan-root",
			"released": true, "r": json.Number("0"), "issued_at": json.Number(issued), "expires_at": json.Number("2000"), "prover": prover.PublicKey}
		msg, err := zkStatementMessage(st)
		if err != nil {
			t.Fatal(err)
		}
		st["sig"] = B64u(prover.key.Sign(msg))
		p := map[string]any{"action": pcactn["action"], "plan": pcactn["plan"], "zk_compliance": st}
		return v.Verify(map[string]any{"pcactn": p, "grant": map[string]any{"id": "g"}})
	}
	if r := run(0, 1500, "1000"); !r.OK {
		t.Fatalf("precondition: a statement inside its window verifies: %+v", r)
	}
	for name, skew := range map[string]float64{"nan": math.NaN(), "+inf": math.Inf(1), "-inf": math.Inf(-1)} {
		if r := run(skew, 5000, "1000"); r.OK || r.Reason != "compliance statement expired" {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if r := run(-5, 1000, "1000"); !r.OK {
		t.Errorf("negative skew must act as zero: %+v", r)
	}
	if r := run(0.5, 1000, "1000.5"); !r.OK {
		t.Errorf("half a millisecond of skew must be honoured: %+v", r)
	}
	if r := run(0, 1000, "1000.5"); r.OK || r.Reason != "compliance statement not yet valid" {
		t.Errorf("no skew: %+v", r)
	}
}
