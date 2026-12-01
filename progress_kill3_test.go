package pca

import (
	"errors"
	"math"
	"strings"
	"testing"
)

func kill3ProgGoal() map[string]any {
	return map[string]any{"objective": map[string]any{"target": []any{1.0}}, "potential": "l1-feature-v1", "metric": "m",
		"epsilon": 1.0, "explorationBudget": 0.0}
}

func kill3ProgZero(t *testing.T, name string, v float64, err error) {
	t.Helper()
	if err == nil || v != 0 {
		t.Errorf("%s: %v %v", name, v, err)
	}
}

func TestKill3ProgressPotentialErrorsReturnZero(t *testing.T) {
	v, err := progAssertInt("x", "w")
	kill3ProgZero(t, "assertInt", v, err)
	v, err = L1FeaturePotential(map[string]any{}, map[string]any{})
	kill3ProgZero(t, "l1 shape", v, err)
	state := map[string]any{"done": []any{}}
	v, err = DagRemainingPotential(map[string]any{}, map[string]any{})
	kill3ProgZero(t, "dag shape", v, err)
	v, err = DagRemainingPotential(map[string]any{"tasks": []any{nil}}, state)
	kill3ProgZero(t, "dag null task", v, err)
	if err == nil || !strings.Contains(err.Error(), "Cannot read properties of null") {
		t.Errorf("dag null task message: %v", err)
	}
	objs := []any{map[string]any{"id": struct{}{}, "cost": 1.0}, map[string]any{"id": struct{}{}, "cost": 1.0}}
	if v, err := DagRemainingPotential(map[string]any{"tasks": objs}, state); err != nil || v != 2 {
		t.Errorf("distinct object ids: %v %v", v, err)
	}
	two := []any{map[string]any{"id": "a", "cost": 1.0}, map[string]any{"id": "a", "cost": 1.0}}
	v, err = DagRemainingPotential(map[string]any{"tasks": two}, state)
	kill3ProgZero(t, "dag duplicate", v, err)
	v, err = DagWeightedPotential(map[string]any{}, map[string]any{})
	kill3ProgZero(t, "weighted shape", v, err)
	v, err = DagWeightedPotential(map[string]any{"tasks": []any{map[string]any{"id": "a", "cost": -1.0}}}, state)
	kill3ProgZero(t, "weighted negative", v, err)
	v, err = DagWeightedPotential(map[string]any{"tasks": []any{map[string]any{"id": "a", "cost": 1.0, "deps": []any{"zz"}}}}, state)
	kill3ProgZero(t, "weighted dependency", v, err)
	big := 9007199254740991.0
	v, err = DagWeightedPotential(map[string]any{"tasks": []any{map[string]any{"id": "a", "cost": big}, map[string]any{"id": "b", "cost": big}}}, state)
	kill3ProgZero(t, "weighted overflow", v, err)
}

func TestKill3ProgressGoalValidationMessages(t *testing.T) {
	if err := progValidateGoal("x"); err == nil || err.Error() != "goal must be an object" {
		t.Fatalf("%v", err)
	}
	g := kill3ProgGoal()
	g["epsilon"] = "x"
	if err := progValidateGoal(g); err == nil || err.Error() != "epsilon: safe integer required" {
		t.Fatalf("%v", err)
	}
}

func TestKill3ProgressDenialSnapshotRegistry(t *testing.T) {
	if got := progDenialOf(&CodedError{Code: "", Msg: "m"}); got != DenyBadPotential {
		t.Fatalf("%q", got)
	}
	bad := map[string]any{"x": math.NaN()}
	_, want := objCanon(bad)
	if _, err := progSnapshot(bad); err == nil || want == nil || err.Error() != want.Error() {
		t.Fatalf("%v / %v", err, want)
	}
	if _, err := PotentialRegistryFrom(map[string]PotentialSpec{"p": {}}); err == nil {
		t.Fatal("a registry accepted a potential without a function")
	}
	if p, err := progPotentialOf(map[string]any{"potential": "nope"}, NewPotentialRegistry(), nil); err == nil || p != 0 {
		t.Fatalf("%v %v", p, err)
	}
}

type kill3Ledger struct{ n int }

func (l *kill3Ledger) AppendCommitment(c string) (int, error) { l.n++; return l.n - 1, nil }
func (l *kill3Ledger) Head() map[string]any                   { return map[string]any{"size": l.n} }

func TestKill3ProgressAnchorRandomSalt(t *testing.T) {
	l := &kill3Ledger{}
	a, err := AnchorTrajectoryHead(l, nil, nil)
	if err != nil || a.Salt == "" || a.Head != "genesis" {
		t.Fatalf("%v %v", a, err)
	}
	b, err := AnchorTrajectoryHead(l, nil, nil)
	if err != nil || b.Salt == a.Salt {
		t.Fatalf("salts repeat: %v %v", b, err)
	}
	fixed := "s"
	c, err := AnchorTrajectoryHead(l, nil, &fixed)
	if err != nil || c.Salt != "s" {
		t.Fatalf("%v %v", c, err)
	}
}

func TestKill3ProgressTrackerRefusals(t *testing.T) {
	goal := kill3ProgGoal()
	commit, err := ProgressGoalDigest(goal)
	if err != nil {
		t.Fatal(err)
	}
	if tr, err := NewProgressTracker(goal, commit, map[string]any{"x": []any{math.NaN()}}, nil, TrackerOptions{}); err == nil || tr != nil {
		t.Fatalf("lenient snapshot: %v %v", tr, err)
	}
	if tr, err := NewProgressTracker(goal, commit, map[string]any{"x": []any{1.0000000000000002}}, nil, TrackerOptions{}); err == nil || tr != nil {
		t.Fatalf("strict digest: %v %v", tr, err)
	}
	calls := 0
	reg := NewPotentialRegistry()
	_ = reg.Register("l1-feature-v1", func(o, s any) (float64, error) {
		calls++
		if calls > 1 {
			return 0, errors.New("gone")
		}
		return 1, nil
	}, "")
	tr, err := NewProgressTracker(goal, commit, map[string]any{"x": []any{0.0}}, reg, TrackerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := tr.Reached(); ok || err == nil || !strings.Contains(err.Error(), "gone") {
		t.Fatalf("%v %v", ok, err)
	}
}

func TestKill3ProgressAttestedSourceNeedsObserver(t *testing.T) {
	_, err := NewAttestedStateSource(AttestedStateSourceOpts{ID: "s"})
	if err == nil || err.Error() != "AttestedStateSource: observeState must be a function" {
		t.Fatalf("%v", err)
	}
}
