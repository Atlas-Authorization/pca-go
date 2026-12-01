package pca

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func p8xDkgShareTo(t *testing.T, st *DkgParticipantState, pkgs []DkgRound1Package, to int64) DkgShareToSend {
	t.Helper()
	sh, err := DkgRound2(st, pkgs)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sh {
		if s.To == to {
			return s
		}
	}
	t.Fatalf("no share for %d", to)
	return DkgShareToSend{}
}

func TestP8xDkgCommitVecRefusesUndecodable(t *testing.T) {
	_, want := Unb64u("!!!")
	_, err := dkgCommitVecOf([]string{B64u(dkgKillBasePoint()), "!!!"})
	if err == nil || err.Error() != want.Error() {
		t.Fatalf("got %v want %v", err, want)
	}
}

func TestP8xDkgShareSigShapeRefusals(t *testing.T) {
	cv, err := dkgCommitVecOf([]string{B64u(dkgKillBasePoint())})
	if err != nil {
		t.Fatal(err)
	}
	if dkgVerifyShareSig(B64u(make([]byte, 10)), []byte("s"), 1, 2, []byte{1}, cv) {
		t.Fatal("a 10-byte signature accepted")
	}
	ident := append([]byte{1}, make([]byte, 31)...)
	bad := B64u(append(ident, frostIDScalar(1).Bytes()...))
	if dkgVerifyShareSig(bad, []byte("s"), 1, 2, []byte{1}, cv) {
		t.Fatal("a signature whose R is the identity point accepted")
	}
}

func TestP8xDkgSignShareRefusesUndecodablePackage(t *testing.T) {
	st := &DkgParticipantState{Identifier: 1, T: 1, N: 1, SessionID: []byte("s"), Coefficients: [][]byte{bytes.Repeat([]byte{3}, 32)},
		Package: DkgRound1Package{CoefficientCommitments: []string{"!!!"}}}
	_, want := Unb64u("!!!")
	if _, err := DkgSignShare(st, 2, []byte{1}); err == nil || err.Error() != want.Error() {
		t.Fatalf("got %v want %v", err, want)
	}
}

func TestP8xDkgRound1ReportsEntropyFailure(t *testing.T) {
	old := frostNetRand
	frostNetRand = func() ([]byte, error) { return nil, errors.New("no entropy") }
	defer func() { frostNetRand = old }()
	if _, err := DkgRound1(1, 1, 1, []byte("s"), DkgRound1Opts{}); err == nil || err.Error() != "no entropy" {
		t.Fatalf("got %v", err)
	}
}

func TestP8xDkgVerifyShareChecks(t *testing.T) {
	sid := []byte("p8x-verify-share")
	states, pkgs := dkgKillParties(t, 2, 2, sid)
	s := p8xDkgShareTo(t, states[0], pkgs, 2)
	signed := DkgSignedShare{From: 1, Share: s.Share, Sig: s.Sig}
	if !DkgVerifyShare(signed, pkgs[0], 2, sid) {
		t.Fatal("precondition: the honest share verifies")
	}
	// a package whose proof of possession fails refuses the share even when the share itself is signed and consistent
	bad := pkgs[0]
	bad.ProofOfKnowledge.Mu = B64u(make([]byte, 32))
	if DkgVerifyRound1(1, bad, sid) {
		t.Fatal("precondition: the tampered proof fails")
	}
	if DkgVerifyShare(signed, bad, 2, sid) {
		t.Fatal("a share under a package with a failing proof accepted")
	}
	// a validly signed share that is not a canonical scalar is refused
	big := bytes.Repeat([]byte{0xff}, 32)
	sig, err := DkgSignShare(states[0], 2, big)
	if err != nil {
		t.Fatal(err)
	}
	if DkgVerifyShare(DkgSignedShare{From: 1, Share: big, Sig: sig}, pkgs[0], 2, sid) {
		t.Fatal("a non-canonical share accepted")
	}
}

func TestP8xDkgComplaintUndecodableFields(t *testing.T) {
	sid := []byte("p8x-complaint")
	_, pkgs := dkgKillParties(t, 2, 2, sid)
	// an undecodable session id shared by the complaint and the package
	odd := append([]DkgRound1Package{}, pkgs...)
	odd[0].SessionID = "!!!"
	c := DkgComplaint{Accused: 1, Accuser: 2, SessionID: "!!!", RevealedShare: B64u([]byte{1})}
	v := DkgVerifyComplaint(c, odd)
	if v.Justified || v.AtFault != nil || v.Disqualify != nil || v.Reason != "malformed complaint" {
		t.Fatalf("session: %+v", v)
	}
	got := DkgResolveBlame(c, nil, odd)
	if got.Guilty != 2 || got.Reason != "malformed complaint — inadmissible" {
		t.Fatalf("blame: %+v", got)
	}
	// an undecodable revealed share
	c = DkgComplaint{Accused: 1, Accuser: 2, SessionID: B64u(sid), RevealedShare: "!!!"}
	v = DkgVerifyComplaint(c, pkgs)
	if v.Justified || v.AtFault != nil || v.Disqualify != nil || v.Reason != "malformed complaint" {
		t.Fatalf("share: %+v", v)
	}
}

func TestP8xDkgQualifiedSetPicksTheFirstMatchingRebuttal(t *testing.T) {
	sid := []byte("p8x-qualified")
	states, pkgs := dkgKillParties(t, 2, 3, sid)
	s := p8xDkgShareTo(t, states[0], pkgs, 2)
	sidB := B64u(sid)
	c := DkgComplaint{Accused: 1, Accuser: 2, SessionID: sidB, RevealedShare: B64u([]byte{1})}
	real := DkgRebuttal{Accused: 1, Accuser: 2, SessionID: sidB, PresentedShare: B64u(s.Share), ShareSig: s.Sig}
	decoy := DkgRebuttal{Accused: 1, Accuser: 3, SessionID: sidB, PresentedShare: B64u([]byte{1})}
	junk := DkgRebuttal{Accused: 1, Accuser: 2, SessionID: sidB, PresentedShare: B64u([]byte{1})}
	if g := DkgResolveBlame(c, &real, pkgs).Guilty; g != 2 {
		t.Fatalf("precondition: the real rebuttal refutes, guilty %d", g)
	}
	if g := DkgResolveBlame(c, &junk, pkgs).Guilty; g != 1 {
		t.Fatalf("precondition: the junk rebuttal convicts, guilty %d", g)
	}
	got := DkgQualifiedSet([]int64{1, 2, 3}, []DkgComplaint{c}, pkgs, []DkgRebuttal{decoy, real, junk})
	if !reflect.DeepEqual(got, []int64{1, 2, 3}) {
		t.Fatalf("the first rebuttal naming this complaint decides: %v", got)
	}
}

func TestP8xDkgFinalizeSessionAndShareLengthChecks(t *testing.T) {
	sid := []byte("p8x-finalize")
	states, pkgs := dkgKillParties(t, 2, 3, sid)
	recv := dkgKillInbox(t, states, pkgs, 1)
	cp := append([]DkgRound1Package{}, pkgs...)
	cp[2].SessionID = B64u([]byte("other"))
	_, err := DkgFinalize(1, states[0], recv, cp, nil, nil)
	if err == nil || err.Error() != "dkgFinalize: participant 3 round-1 package is from a different session" {
		t.Fatalf("session: %v", err)
	}
	st := *states[0]
	st.Coefficients = [][]byte{make([]byte, 65), st.Coefficients[1]}
	if _, err := DkgFinalize(1, &st, recv, pkgs, nil, nil); err == nil || !strings.Contains(err.Error(), "longer than 64 bytes") {
		t.Fatalf("coefficients: %v", err)
	}
	empty := append([]DkgReceivedShare{}, recv...)
	empty[1].Share = []byte{}
	if _, err := DkgFinalize(1, states[0], empty, pkgs, nil, nil); err == nil || err.Error() != "ct-scalar: reduce takes 1..64 bytes" {
		t.Fatalf("empty share: %v", err)
	}
	one := append([]DkgReceivedShare{}, recv...)
	one[1].Share = []byte{1}
	if _, err := DkgFinalize(1, states[0], one, pkgs, nil, nil); err == nil || !strings.Contains(err.Error(), "inconsistent") {
		t.Fatalf("one-byte share: %v", err)
	}
}

func TestP8xDkgSimulateRefusesNonPositiveIdentifier(t *testing.T) {
	_, err := FrostDkgSimulate(1, 2, DkgSimulateOpts{Identifiers: []int64{0, 1}, SessionID: []byte("s")})
	if err == nil || err.Error() != "frostDkgSimulate: identifiers must be positive integers" {
		t.Fatalf("got %v", err)
	}
}
