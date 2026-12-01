package pca

import (
	"math"
	"testing"
)

func TestK3xProgressRemainingOverflowReturnsZero(t *testing.T) {
	big := 9007199254740991.0
	objective := map[string]any{"tasks": []any{map[string]any{"id": "a", "cost": big}, map[string]any{"id": "b", "cost": big}}}
	v, err := DagRemainingPotential(objective, map[string]any{"done": []any{}})
	if v != 0 || err == nil || err.Error() != "remaining: safe integer required" {
		t.Fatalf("got %v %v", v, err)
	}
}

func TestK3xProgressWeightedBadDepsReturnsZero(t *testing.T) {
	objective := map[string]any{"tasks": []any{map[string]any{"id": "a", "cost": 1.0, "deps": []any{1.0}}}}
	v, err := DagWeightedPotential(objective, map[string]any{"done": []any{}})
	if v != 0 || err == nil || err.Error() != "dag-weighted-v1: bad deps" {
		t.Fatalf("got %v %v", v, err)
	}
}

func TestK3xProgressObserveRefusesAnUncanonicalState(t *testing.T) {
	kp := killFixKey("att-src-nan")
	src, err := NewAttestedStateSource(AttestedStateSourceOpts{ID: "src", SignerSecret: kp.Seed(),
		ObserveState: func(StateObservationRequest) (any, error) { return map[string]any{"x": math.NaN()}, nil }})
	if err != nil {
		t.Fatal(err)
	}
	obs, err := src.Observe(StateObservationRequest{ActionDigest: "a", GoalCommitment: "g", PriorDigest: "p"})
	if err == nil || obs != nil || len(src.Attestations()) != 0 {
		t.Fatalf("an uncanonical state was attested: %v %v", obs, err)
	}
}

// An attestation missing only some of its digests is not indexed: a step with those same digests absent must not match it.
func TestK3xProgressAttestedVerifierNeedsAllThreeDigests(t *testing.T) {
	_, kp := kill4AttSource(t)
	stmt := map[string]any{"source": "src", "goal_commitment": "g", "action_digest": "a", "prior_digest": nil, "state_digest": nil}
	att := kill4SignedAtt(t, kp, stmt, "prior_digest", "state_digest")
	h, err := HashCanonical(map[string]any{"t": "pca-evidence", "e": att})
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyStateAttestation(att, kp.Public, nil) {
		t.Fatal("fixture: the attestation must verify on its own")
	}
	verify := AttestedStateVerifier(AttestedStateVerifierOpts{TrustedKeys: map[string]string{"src": kp.Public}, Attestations: []any{att}})
	if verify(map[string]any{"state_source": "src", "action_digest": "a", "evidence_digest": h}) {
		t.Fatal("a partial attestation matched a step")
	}
}

func TestK3xProgressStepWithUndigestableActionIsDenied(t *testing.T) {
	reg := kill4ProgReg(t, kill4ProgDist)
	tr, _, _ := kill4ProgTracker(t, reg, map[string]any{"x": []any{3.0}})
	res := tr.Step(map[string]any{"x": []any{2.0}}, "\xED\xA0\x80")
	if res.OK || res.Reason != DenyBadPotential || len(tr.Steps()) != 0 {
		t.Fatalf("%+v", res)
	}
}
