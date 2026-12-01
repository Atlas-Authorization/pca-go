package pca

import (
	"errors"
	"testing"
)

func TestN2xGuardianSignerServiceAcceptsSmallPositiveTtl(t *testing.T) {
	one := 1.0
	o := fssBase()
	o.SessionTtlMs = &one
	if s, err := NewGuardianSignerService(o); err != nil || s == nil {
		t.Fatalf("a ttl of 1 ms is positive and finite: %v", err)
	}
}

func TestN2xGuardianSignerServiceDefaultClockStampsSessions(t *testing.T) {
	s, err := NewGuardianSignerService(fssBase())
	if err != nil {
		t.Fatal(err)
	}
	r := s.Round1(map[string]any{"typ": "pca.frost.round1.v1", "session_id": "s1"})
	if r["ok"] != true {
		t.Fatalf("round 1: %v", r)
	}
	if s.sessions["s1"] == nil || !(s.sessions["s1"].createdAt > 0) {
		t.Fatalf("the default clock must stamp the session")
	}
}

func TestN2xGuardianSignerServiceProofOfPossessionFailureIsAnError(t *testing.T) {
	o := fssBase()
	o.Rand = func() ([]byte, error) { return nil, errors.New("no entropy") }
	if s, err := NewGuardianSignerService(o); err == nil || s != nil {
		t.Fatalf("a failing proof of possession must fail construction: %v %v", s, err)
	}
}
