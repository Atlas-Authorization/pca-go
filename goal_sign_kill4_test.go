package pca

import (
	"math"
	"testing"
)

func p7xGoalSigned(t *testing.T) (map[string]any, *KeyPair) {
	t.Helper()
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	s, err := GoalSignPayload("p7x", map[string]any{"a": goalNum(1)}, kp, nil)
	if err != nil || s == nil {
		t.Fatalf("sign: %v %v", s, err)
	}
	if !GoalVerifyPayload(s, "p7x", []any{kp.Public}) {
		t.Fatal("precondition: the signed payload must verify against its pin")
	}
	return s, kp
}

func TestP7xGoalVerifyAnyNullPinRefuses(t *testing.T) {
	s, kp := p7xGoalSigned(t)
	if GoalVerifyPayload(s, "p7x", []any{nil, kp.Public}) {
		t.Error("a null pin before the matching one must refuse")
	}
	if GoalVerifyPayload(s, "p7x", []any{nil}) {
		t.Error("a lone null pin must refuse")
	}
}

func TestP7xGoalVerifyStopsAtTheFirstMatchingPin(t *testing.T) {
	s, kp := p7xGoalSigned(t)
	if !GoalVerifyPayload(s, "p7x", []any{map[string]any{"pk": kp.Public}, nil}) {
		t.Error("pins after the matching one are never read")
	}
}

func TestP7xGoalSignRefusalsAreReported(t *testing.T) {
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if r, err := GoalSignGoalArtifact("p7x", map[string]any{"signer": kp.Public, "x": math.NaN()}, kp, nil); err == nil || r != nil {
		t.Errorf("a non-canonical body: %v %v", r, err)
	}
	if r, err := GoalSignPayload("p7x", math.NaN(), kp, nil); err == nil || r != nil {
		t.Errorf("a non-canonical payload: %v %v", r, err)
	}
	if id, err := GoalSignerID([]byte{1, 2, 3}); err == nil || id != "" {
		t.Errorf("a short seed: %q %v", id, err)
	}
	if id, err := GoalSignerID(fill(32, 3)); err != nil || id == "" {
		t.Errorf("a good seed: %q %v", id, err)
	}
}

func TestP7xGoalSignGoalArtifactNeedsAnObjectBody(t *testing.T) {
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		r := recover()
		th, ok := r.(*anlThrow)
		if !ok || th == nil {
			t.Fatalf("expected the reference throw, got %#v", r)
		}
	}()
	goalSignGoalArtifact("p7x", "not an object", kp)
}
