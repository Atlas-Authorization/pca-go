package pca

import (
	"reflect"
	"strings"
	"testing"
)

// Round 2 surfaces an unusable secret polynomial instead of continuing without it.
func TestN7yDkgRound2RefusesUnusableSecretCoefficients(t *testing.T) {
	states, pkgs := dkgKillParties(t, 2, 2, []byte("n7y-round2-coeffs"))
	st := *states[0]
	st.Coefficients = [][]byte{make([]byte, 65), st.Coefficients[1]}
	_, err := DkgRound2(&st, pkgs)
	if err == nil || !strings.Contains(err.Error(), "longer than 64 bytes") {
		t.Fatalf("got %v", err)
	}
}

// Each complaint is resolved against the rebuttal that names its own accused, accuser and session, wherever it sits in the list.
func TestN7yDkgQualifiedSetMatchesRebuttalsToTheirComplaint(t *testing.T) {
	sid := []byte("n7y-qualified-session")
	sim, err := FrostDkgSimulate(2, 3, DkgSimulateOpts{SessionID: sid, Cheaters: []int64{1}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(sim.Qualified, []int64{2, 3}) || len(sim.Complaints) == 0 || len(sim.Rebuttals) == 0 {
		t.Fatalf("precondition: qualified %v complaints %d rebuttals %d", sim.Qualified, len(sim.Complaints), len(sim.Rebuttals))
	}
	unrelated := DkgRebuttal{Accused: 9, Accuser: 8, SessionID: "other"}
	rebuttals := append([]DkgRebuttal{unrelated}, sim.Rebuttals...)
	got := DkgQualifiedSet([]int64{1, 2, 3}, sim.Complaints, sim.Round1Packages, rebuttals)
	if !reflect.DeepEqual(got, []int64{2, 3}) {
		t.Fatalf("the convicted cheater must stay excluded, got %v", got)
	}
}

// The simulation refuses a round-1 package whose proof of possession does not verify (a zero proof nonce commits to the identity point).
func TestN7yFrostDkgSimulateRefusesAFailingProofOfPossession(t *testing.T) {
	old := frostNetRand
	frostNetRand = func() ([]byte, error) { return make([]byte, 32), nil }
	defer func() { frostNetRand = old }()
	coeffs := [][][]byte{{append(make([]byte, 31), 7)}}
	_, err := FrostDkgSimulate(1, 1, DkgSimulateOpts{SessionID: []byte("n7y-pop"), CoefficientsByParticipant: coeffs})
	if err == nil || !strings.Contains(err.Error(), "PoP verification failed for participant 1") {
		t.Fatalf("got %v", err)
	}
}
