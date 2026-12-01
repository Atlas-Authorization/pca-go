package pca

import (
	"bytes"
	"strings"
	"testing"
)

func TestK4xDkgRound1RefusesAnOverlongPopNonce(t *testing.T) {
	_, err := DkgRound1(1, 1, 1, []byte("s"), DkgRound1Opts{PopNonce: bytes.Repeat([]byte{1}, 65)})
	if err == nil || err.Error() != "frost: scalar input longer than 64 bytes" {
		t.Errorf("got %v", err)
	}
}

func TestK4xDkgFinalizeRefusesA65ByteShare(t *testing.T) {
	sid := []byte("finalize-session")
	states, pkgs := dkgKillParties(t, 2, 3, sid)
	recv := dkgKillInbox(t, states, pkgs, 1)
	recv[1].Share = bytes.Repeat([]byte{1}, 65)
	_, err := DkgFinalize(1, states[0], recv, pkgs, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "ct-scalar: reduce takes 1..64 bytes") {
		t.Fatalf("%v", err)
	}
}
