package pca

import (
	"errors"
	"math"
	"testing"
)

func kill4ProgGoal(pot string) map[string]any {
	return map[string]any{"objective": map[string]any{"target": []any{1.0}}, "potential": pot, "metric": "m", "epsilon": 1.0, "explorationBudget": 0.0}
}

func kill4ProgDist(o, s any) (float64, error) {
	m, _ := s.(map[string]any)
	x, _ := m["x"].([]any)
	f, _ := jsNum(x[0])
	return math.Abs(f - 1), nil
}

func kill4ProgReg(t *testing.T, fn PotentialFn) *PotentialRegistry {
	t.Helper()
	reg := NewPotentialRegistry()
	if err := reg.Register("kill4-p", fn, ""); err != nil {
		t.Fatal(err)
	}
	return reg
}

func kill4ProgTracker(t *testing.T, reg *PotentialRegistry, initial any) (*ProgressTracker, map[string]any, string) {
	t.Helper()
	goal := kill4ProgGoal("kill4-p")
	commit, err := ProgressGoalDigest(goal)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := NewProgressTracker(goal, commit, initial, reg, TrackerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return tr, goal, commit
}

func TestKill4ProgressAdvanceKeepsEarlierErrors(t *testing.T) {
	// the snapshot error must not be overwritten by a later successful digest of the nil after state
	reg := kill4ProgReg(t, func(o, s any) (float64, error) {
		if s == nil {
			return 0, nil
		}
		return 5, nil
	})
	tr, _, _ := kill4ProgTracker(t, reg, map[string]any{"x": []any{3.0}})
	res := tr.Step(map[string]any{"x": []any{math.NaN()}}, "act")
	if res.OK || res.Reason != DenyBadPotential || len(tr.Steps()) != 0 {
		t.Fatalf("%+v", res)
	}

	// a failing potential of the before state must not be overwritten by the after state's potential
	calls := 0
	reg2 := kill4ProgReg(t, func(o, s any) (float64, error) {
		calls++
		if calls == 2 {
			return 0, errors.New("boom")
		}
		return 5, nil
	})
	tr2, _, _ := kill4ProgTracker(t, reg2, map[string]any{"x": []any{3.0}})
	res = tr2.Step(map[string]any{"x": []any{2.0}}, "act")
	if res.OK || res.Reason != DenyBadPotential || res.StepUp {
		t.Fatalf("%+v", res)
	}
}

func TestKill4ProgressVerifyStepRecoversAndKeepsErrors(t *testing.T) {
	reg := kill4ProgReg(t, kill4ProgDist)
	tr, goal, commit := kill4ProgTracker(t, reg, map[string]any{"x": []any{3.0}})
	res := tr.Step(map[string]any{"x": []any{2.0}}, "act")
	if !res.OK {
		t.Fatalf("%+v", res)
	}
	off := false
	base := VerifyStepOptions{Registry: reg, RequireAttestedState: &off}
	if r := VerifyProgressStep(goal, commit, res.Step, base); !r.OK {
		t.Fatalf("baseline: %+v", r)
	}

	// a panicking potential is a malformed step, not a crash
	boom := kill4ProgReg(t, func(o, s any) (float64, error) { panic("potential") })
	if r := VerifyProgressStep(goal, commit, res.Step, VerifyStepOptions{Registry: boom, RequireAttestedState: &off}); r.OK || r.Reason != DenyMalformed {
		t.Fatalf("panicking potential: %+v", r)
	}

	// a panicking attestation hook is a failed attestation
	att := base
	att.Attestation = func(map[string]any) bool { panic("hook") }
	if r := VerifyProgressStep(goal, commit, res.Step, att); r.OK || r.Reason != DenyAttestationFailed {
		t.Fatalf("panicking attestation: %+v", r)
	}
}

func TestKill4ProgressVerifyStepBeforePotentialErrorWins(t *testing.T) {
	reg := kill4ProgReg(t, func(o, s any) (float64, error) {
		if s == "bad" {
			return 0, errors.New("nope")
		}
		return 0, nil
	})
	goal := kill4ProgGoal("kill4-p")
	commit, err := ProgressGoalDigest(goal)
	if err != nil {
		t.Fatal(err)
	}
	bd, _ := ProgressStateDigest("bad")
	ad, _ := ProgressStateDigest("ok")
	body := map[string]any{"goal_commitment": commit, "seq": jsNumber(0), "before": "bad", "after": "ok", "before_digest": bd, "after_digest": ad,
		"action_digest": "a", "mode": "exploration", "potential_before": jsNumber(0), "potential_after": jsNumber(0), "charge": jsNumber(1),
		"state_source": "s", "evidence_digest": "e", "prev": progressGenesis}
	digest, err := progStepBodyDigest(body)
	if err != nil {
		t.Fatal(err)
	}
	step := map[string]any{"digest": digest}
	for k, v := range body {
		step[k] = v
	}
	if r := VerifyProgressStep(goal, commit, step, VerifyStepOptions{Registry: reg}); r.OK || r.Reason != DenyBadPotential {
		t.Fatalf("%+v", r)
	}
}

func TestKill4ProgressTrajectoryBadInitial(t *testing.T) {
	goal := kill3ProgGoal()
	commit, err := ProgressGoalDigest(goal)
	if err != nil {
		t.Fatal(err)
	}
	r := VerifyTrajectory(goal, commit, []any{}, VerifyTrajectoryOptions{HasInitial: true, Initial: map[string]any{"x": []any{math.NaN()}}})
	if r.OK || r.Reason != DenyMalformed || r.At != -1 {
		t.Fatalf("%+v", r)
	}
}

func kill4AttSource(t *testing.T) (*AttestedStateSource, *KeyPair) {
	t.Helper()
	kp := killFixKey("att-src")
	src, err := NewAttestedStateSource(AttestedStateSourceOpts{ID: "src", SignerSecret: kp.Seed(),
		ObserveState: func(StateObservationRequest) (any, error) { return map[string]any{"x": 1.0}, nil }})
	if err != nil {
		t.Fatal(err)
	}
	return src, kp
}

func kill4SignedAtt(t *testing.T, kp *KeyPair, stmt map[string]any, drop ...string) map[string]any {
	t.Helper()
	msg, err := progAttestationMessage(stmt, "ed25519", false, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := SignSuiteArtifact(nil, kp, msg)
	if err != nil {
		t.Fatal(err)
	}
	att := map[string]any{}
	for k, v := range stmt {
		att[k] = v
	}
	for _, k := range drop {
		delete(att, k)
	}
	for k, v := range fields {
		att[k] = v
	}
	return att
}

func TestKill4ProgressAttestedSourceSigningFailureAndVerify(t *testing.T) {
	src, kp := kill4AttSource(t)
	obs, err := src.Observe(StateObservationRequest{ActionDigest: "a", GoalCommitment: "g", PriorDigest: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyStateAttestation(obs.Evidence, kp.Public, nil) {
		t.Fatal("a fresh attestation was refused")
	}
	src.key = nil
	if _, err := src.Observe(StateObservationRequest{ActionDigest: "a", GoalCommitment: "g", PriorDigest: "p"}); err == nil {
		t.Fatal("an attestation was emitted without a signing key")
	}

	// signed over source "" with the source member absent: refused (a missing source is not the empty source)
	stmt := map[string]any{"source": "", "goal_commitment": "g", "action_digest": "a", "prior_digest": "p", "state_digest": "s"}
	if VerifyStateAttestation(kill4SignedAtt(t, kp, stmt, "source"), kp.Public, nil) {
		t.Fatal("an attestation without a source member verified")
	}
	stmt["source"] = "src"
	if !VerifyStateAttestation(kill4SignedAtt(t, kp, stmt), kp.Public, nil) {
		t.Fatal("control attestation refused")
	}
}

func TestKill4ProgressAttestedVerifierIndexesOnlyFullDigests(t *testing.T) {
	_, kp := kill4AttSource(t)
	// the digests are absent (null in the signed statement): the attestation must not be indexed under the empty digests
	stmt := map[string]any{"source": "src", "goal_commitment": "g", "action_digest": nil, "prior_digest": nil, "state_digest": nil}
	att := kill4SignedAtt(t, kp, stmt, "action_digest", "prior_digest", "state_digest")
	h, err := HashCanonical(map[string]any{"t": "pca-evidence", "e": att})
	if err != nil {
		t.Fatal(err)
	}
	verify := AttestedStateVerifier(AttestedStateVerifierOpts{TrustedKeys: map[string]string{"src": kp.Public}, Attestations: []any{att}})
	if verify(map[string]any{"state_source": "src", "evidence_digest": h}) {
		t.Fatal("an attestation without digests matched a step without digests")
	}
}
