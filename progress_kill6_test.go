package pca

import (
	"errors"
	"math"
	"strings"
	"testing"
)

func p3xWantZeroErr(t *testing.T, name string, v float64, err error, msg string) {
	t.Helper()
	if v != 0 || err == nil || !strings.Contains(err.Error(), msg) {
		t.Errorf("%s: got %v %v, want 0 and %q", name, v, err, msg)
	}
}

func TestP3xProgressPotentialsRefuseWithZeroAndTheirMessages(t *testing.T) {
	v, err := L1FeaturePotential(map[string]any{"target": []any{"a"}}, map[string]any{"x": []any{1.0}})
	p3xWantZeroErr(t, "l1 bad target", v, err, "target: safe integer required")
	v, err = L1FeaturePotential(map[string]any{"target": []any{1.0}}, map[string]any{"x": []any{"a"}})
	p3xWantZeroErr(t, "l1 bad x", v, err, "x: safe integer required")

	done := map[string]any{"done": []any{}}
	nums := []any{map[string]any{"id": 1.0, "cost": 2.0}, map[string]any{"id": 2.0, "cost": 3.0}}
	if v, err := DagRemainingPotential(map[string]any{"tasks": nums}, map[string]any{"done": []any{1.0}}); err != nil || v != 3 {
		t.Errorf("numeric ids: %v %v", v, err)
	}
	v, err = DagRemainingPotential(map[string]any{"tasks": nums}, map[string]any{"done": []any{9.0}})
	p3xWantZeroErr(t, "unknown done", v, err, "dag-remaining-v1: unknown task 9")
	v, err = DagRemainingPotential(map[string]any{"tasks": []any{map[string]any{"id": "a", "cost": "x"}}}, done)
	p3xWantZeroErr(t, "bad cost", v, err, "cost: safe integer required")

	a := map[string]any{"id": "a", "cost": 1.0}
	v, err = DagWeightedPotential(map[string]any{"tasks": []any{map[string]any{"id": "a", "cost": 1.0, "deps": []any{"zz"}}}}, done)
	p3xWantZeroErr(t, "unknown dependency", v, err, "dag-weighted-v1: bad dependency zz")
	v, err = DagWeightedPotential(map[string]any{"tasks": []any{map[string]any{"id": "a", "cost": 1.0, "deps": []any{"a"}}}}, done)
	p3xWantZeroErr(t, "self dependency", v, err, "dag-weighted-v1: bad dependency a")
	v, err = DagWeightedPotential(map[string]any{"tasks": []any{a}}, map[string]any{"done": []any{"zz"}})
	p3xWantZeroErr(t, "unknown done", v, err, "dag-weighted-v1: unknown task zz")
	v, err = DagWeightedPotential(map[string]any{"tasks": []any{a}}, map[string]any{"done": []any{"a", "a"}})
	p3xWantZeroErr(t, "duplicate done", v, err, "dag-weighted-v1: duplicate done")
}

func TestP3xProgressDenialOfAPlainErrorIsBadPotential(t *testing.T) {
	if got := progDenialOf(errors.New("plain")); got != DenyBadPotential {
		t.Fatalf("got %q", got)
	}
	if got := progDenialOf(progErr(DenySeqMismatch, "m")); got != DenySeqMismatch {
		t.Fatalf("coded: got %q", got)
	}
}

func TestP3xProgressRegistryRefusesAFrozenRegistryAndANilFunction(t *testing.T) {
	r := NewPotentialRegistry()
	if err := r.Register("p3x-nil", nil, ""); err == nil || err.Error() != "potential must be a function" {
		t.Fatalf("nil fn: %v", err)
	}
	if r.Has("p3x-nil") {
		t.Fatal("a nil function was registered")
	}
	fn := func(o, s any) (float64, error) { return 0, nil }
	r.Freeze()
	if err := r.Register("p3x-late", fn, ""); err == nil || err.Error() != "registry is frozen" || r.Has("p3x-late") {
		t.Fatalf("frozen: %v", err)
	}
}

func TestP3xProgressNegativePotentialIsRefusedWithZero(t *testing.T) {
	reg := NewPotentialRegistry()
	if err := reg.Register("p3x-neg", func(o, s any) (float64, error) { return -1, nil }, ""); err != nil {
		t.Fatal(err)
	}
	p, err := progPotentialOf(map[string]any{"potential": "p3x-neg"}, reg, nil)
	p3xWantZeroErr(t, "negative potential", p, err, "potential must be >= 0")
	if progDenialOf(err) != DenyBadPotential {
		t.Fatalf("code %q", progDenialOf(err))
	}
}

func TestP3xProgressGoalWithoutAnObjectiveHasNoDigestOrCommitment(t *testing.T) {
	g := kill3ProgGoal()
	delete(g, "objective")
	d, err := ProgressGoalDigest(g)
	if d != "" || err == nil || err.Error() != "canonicalize: unsupported type undefined" {
		t.Fatalf("got %q %v", d, err)
	}
	bad := kill3ProgGoal()
	delete(bad, "epsilon")
	if c, err := ProgressCommitGoal(bad); c != nil || err == nil {
		t.Fatalf("an invalid goal was committed: %v %v", c, err)
	}
}

func TestP3xProgressInMemorySource(t *testing.T) {
	s, err := NewInMemoryStateSource(map[string]any{"x": 1.0}, "")
	if err != nil || s.ID() != "in-memory" {
		t.Fatalf("default id: %v %v", s, err)
	}
	if _, err := NewInMemoryStateSource(map[string]any{"x": math.NaN()}, "src"); err == nil {
		t.Fatal("an uncanonical initial state was accepted")
	}
	req := StateObservationRequest{ActionDigest: "a", GoalCommitment: "g", PriorDigest: "p"}
	if _, err := s.Observe(req); err != nil {
		t.Fatal(err)
	}
	if len(s.Requests) != 1 || s.Requests[0] != req {
		t.Fatalf("requests: %+v", s.Requests)
	}
	nan := &InMemoryStateSource{cur: map[string]any{"x": math.NaN()}, id: "x"}
	if o, err := nan.Observe(req); err == nil || o != nil {
		t.Fatalf("an uncanonical world was observed: %v %v", o, err)
	}
	loose := &InMemoryStateSource{cur: map[string]any{"x": []any{1.0000000000000002}}, id: "x"}
	if o, err := loose.Observe(req); err == nil || o != nil {
		t.Fatalf("a state with no strict digest was observed: %v %v", o, err)
	}
}

func TestP3xProgressAttestedSourceRefusesAFailedObservationAndCarriesItsPqKey(t *testing.T) {
	kp := killFixKey("p3x-att")
	boom := errors.New("observer down")
	src, err := NewAttestedStateSource(AttestedStateSourceOpts{ID: "src", SignerSecret: kp.Seed(),
		ObserveState: func(StateObservationRequest) (any, error) { return nil, boom }})
	if err != nil {
		t.Fatal(err)
	}
	if o, err := src.Observe(StateObservationRequest{ActionDigest: "a"}); !errors.Is(err, boom) || o != nil || len(src.Attestations()) != 0 {
		t.Fatalf("got %v %v", o, err)
	}

	pq, err := GeneratePqKeyPairFromSeed("ML-DSA-65", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	hy, err := NewAttestedStateSource(AttestedStateSourceOpts{ID: "src", SignerSecret: kp.Seed(), Suite: &SuiteOpts{Alg: "hybrid-ed25519-ml-dsa-65", Pq: pq},
		ObserveState: func(StateObservationRequest) (any, error) { return map[string]any{"x": 1.0}, nil }})
	if err != nil {
		t.Fatal(err)
	}
	obs, err := hy.Observe(StateObservationRequest{ActionDigest: "a", GoalCommitment: "g", PriorDigest: "p"})
	if err != nil {
		t.Fatal(err)
	}
	att, ok := obs.Evidence.(map[string]any)
	if !ok || att["pq_pk"] != pq.Public || att["alg"] != "hybrid-ed25519-ml-dsa-65" {
		t.Fatalf("a hybrid attestation must carry its pq key: %v", obs.Evidence)
	}
}

func TestP3xProgressAttestedVerifierRefusesAnAttestationOfAnotherSource(t *testing.T) {
	_, kp := kill4AttSource(t)
	step := func(att map[string]any) map[string]any {
		h, err := HashCanonical(map[string]any{"t": "pca-evidence", "e": att})
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"state_source": "src", "action_digest": "a", "before_digest": "p", "after_digest": "s", "evidence_digest": h}
	}
	verify := func(att map[string]any) bool {
		return AttestedStateVerifier(AttestedStateVerifierOpts{TrustedKeys: map[string]string{"src": kp.Public}, Attestations: []any{att}})(step(att))
	}
	stmt := map[string]any{"source": "src", "goal_commitment": "g", "action_digest": "a", "prior_digest": "p", "state_digest": "s"}
	if !verify(kill4SignedAtt(t, kp, stmt)) {
		t.Fatal("control attestation refused")
	}
	stmt["source"] = "other"
	if verify(kill4SignedAtt(t, kp, stmt)) {
		t.Fatal("an attestation naming another source matched the step")
	}
}

type p3xEvidenceSource struct{ ev any }

func (p3xEvidenceSource) ID() string { return "p3x" }
func (s p3xEvidenceSource) Observe(StateObservationRequest) (*StateObservation, error) {
	state := map[string]any{"x": []any{2.0}}
	d, _ := ProgressStateDigest(state)
	return &StateObservation{State: state, StateDigest: d, Source: "p3x", Evidence: s.ev}, nil
}

func TestP3xProgressStepObservedRefusesUncanonicalEvidence(t *testing.T) {
	reg := kill4ProgReg(t, kill4ProgDist)
	tr, _, _ := kill4ProgTracker(t, reg, map[string]any{"x": []any{3.0}})
	res := tr.StepObserved(p3xEvidenceSource{ev: math.NaN()}, "act")
	if res.OK || res.Reason != DenyStateSourceMismatch || len(tr.Steps()) != 0 {
		t.Fatalf("%+v", res)
	}
	if res := tr.StepObserved(p3xEvidenceSource{ev: "fine"}, "act"); !res.OK {
		t.Fatalf("control: %+v", res)
	}
}

func TestP3xProgressVerifyStepRefusesAStepWhoseBodyCannotBeDigested(t *testing.T) {
	reg := kill4ProgReg(t, kill4ProgDist)
	tr, goal, commit := kill4ProgTracker(t, reg, map[string]any{"x": []any{3.0}})
	res := tr.Step(map[string]any{"x": []any{2.0}}, "act")
	if !res.OK {
		t.Fatalf("%+v", res)
	}
	step := map[string]any{"zz": math.NaN()}
	for k, v := range res.Step {
		step[k] = v
	}
	off := false
	r := VerifyProgressStep(goal, commit, step, VerifyStepOptions{Registry: reg, RequireAttestedState: &off})
	if r.OK || r.Reason != DenyMalformed {
		t.Fatalf("%+v", r)
	}
}
