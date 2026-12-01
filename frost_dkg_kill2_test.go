package pca

import (
	"errors"
	"strings"
	"testing"
)

func TestN7xDkgVerifyShareSigRefusesMalformedSignatureText(t *testing.T) {
	cv, err := dkgCommitVecOf([]string{B64u(dkgKillBasePoint())})
	if err != nil {
		t.Fatal(err)
	}
	for _, sig := range []string{"***", "", B64u(make([]byte, 63)), B64u(make([]byte, 65))} {
		if dkgVerifyShareSig(sig, []byte("s"), 1, 2, []byte{1}, cv) {
			t.Fatalf("%q accepted", sig)
		}
	}
}

func TestN7xDkgFinalizeIdentityAndPackageChecks(t *testing.T) {
	sid := []byte("n7x-finalize-session")
	states, pkgs := dkgKillParties(t, 2, 3, sid)
	recv := dkgKillInbox(t, states, pkgs, 1)
	_, err := DkgFinalize(2, states[0], recv, pkgs, nil, nil)
	if err == nil || err.Error() != "dkgFinalize: myState.identifier != myIdentifier" {
		t.Fatalf("a state of another participant: %v", err)
	}
	_, err = DkgFinalize(1, states[0], recv, pkgs[1:], nil, nil)
	if err == nil || err.Error() != "dkgFinalize: my own package is missing from allCommitments" {
		t.Fatalf("own package missing: %v", err)
	}
}

func TestN7xFrostDkgSimulateReportsAnEntropyFailure(t *testing.T) {
	old := frostNetRand
	frostNetRand = func() ([]byte, error) { return nil, errors.New("no entropy") }
	defer func() { frostNetRand = old }()
	_, err := FrostDkgSimulate(2, 3, DkgSimulateOpts{})
	if err == nil || !strings.Contains(err.Error(), "no entropy") {
		t.Fatalf("%v", err)
	}
}
