package pca

import "testing"

func TestN3zFrostSignRefusesAnOversizedNonce(t *testing.T) {
	ks := fkKeys(t, 80)
	p := ks.ParticipantShares[0]
	c := fkCommit(t, p, 81, 82)
	long := make([]byte, 65)
	for i := range long {
		long[i] = 9
	}
	comms := []FrostCommitment{c.Commitment}
	_, err := FrostSign(1, p.Share, ks.GroupPublicKey, FrostNonces{Hiding: long, Binding: c.BindingNonce}, []byte("m"), comms, FrostSignOpts{})
	fkWantErr(t, err, "longer than 64 bytes")
	_, err = FrostSign(1, p.Share, ks.GroupPublicKey, FrostNonces{Hiding: c.HidingNonce, Binding: long}, []byte("m"), comms, FrostSignOpts{})
	fkWantErr(t, err, "longer than 64 bytes")
}

func TestN3zFrostSignRefusesAMalformedVerificationShare(t *testing.T) {
	ks := fkKeys(t, 83)
	p := ks.ParticipantShares[0]
	c := fkCommit(t, p, 84, 85)
	o := FrostSignOpts{VerificationShares: []FrostVerificationShare{{Identifier: 1, PublicKey: make([]byte, 31)}}}
	_, err := FrostSign(1, p.Share, ks.GroupPublicKey, FrostNonces{Hiding: c.HidingNonce, Binding: c.BindingNonce}, []byte("m"), []FrostCommitment{c.Commitment}, o)
	fkWantErr(t, err, "point must be 32 bytes")
}

func TestN3zFrostVerifySigShareFalseOnMalformedOwnCommitment(t *testing.T) {
	ks := fkKeys(t, 86)
	p := ks.ParticipantShares[0]
	c := fkCommit(t, p, 87, 88)
	comms := []FrostCommitment{c.Commitment}
	sh := FrostSigShare{Identifier: 1, SigShare: fkRep(1)}
	badH := c.Commitment
	badH.Hiding = c.Commitment.Hiding[:31]
	if FrostVerifySigShare(1, ks.GroupPublicKey, badH, sh, comms, ks.GroupPublicKey, []byte("m")) {
		t.Fatal("a malformed hiding commitment is refused")
	}
	badB := c.Commitment
	badB.Binding = c.Commitment.Binding[:31]
	if FrostVerifySigShare(1, ks.GroupPublicKey, badB, sh, comms, ks.GroupPublicKey, []byte("m")) {
		t.Fatal("a malformed binding commitment is refused")
	}
}
