package pca

import "testing"

func TestK2xFrostGroupCommitmentRefusesABadPoint(t *testing.T) {
	ks := fkKeys(t, 90)
	good := fkCommit(t, ks.ParticipantShares[0], 91, 92).Commitment
	badH, badB := good, good
	badH.Hiding = good.Hiding[:5]
	badB.Binding = good.Binding[:5]
	for name, c := range map[string]FrostCommitment{"hiding": badH, "binding": badB} {
		if r, err := frostGroupCommitment([]FrostCommitment{c}, nil); err == nil || r != nil {
			t.Errorf("%s: %v %v", name, r, err)
		}
	}
}

// A participant list with identifier 0 gives a zero coefficient, which is refused.
func TestK2xFrostLambdaZeroCoefficientIsRefused(t *testing.T) {
	l, err := frostLambda([]int64{0, 1}, 1)
	fkWantErr(t, err, "zero Lagrange coefficient")
	if l != nil {
		t.Fatalf("got %v", l)
	}
}

func TestK2xFrostSignRefusesOverlongNonces(t *testing.T) {
	ks := fkKeys(t, 95)
	p := ks.ParticipantShares[0]
	c := fkCommit(t, p, 96, 97)
	comms := []FrostCommitment{c.Commitment}
	long := make([]byte, 65)
	long[0] = 1
	_, err := FrostSign(1, p.Share, ks.GroupPublicKey, FrostNonces{Hiding: long, Binding: c.BindingNonce}, []byte("m"), comms, FrostSignOpts{})
	fkWantErr(t, err, "longer than 64 bytes")
	_, err = FrostSign(1, p.Share, ks.GroupPublicKey, FrostNonces{Hiding: c.HidingNonce, Binding: long}, []byte("m"), comms, FrostSignOpts{})
	fkWantErr(t, err, "longer than 64 bytes")
}

// A nonce pair signs once: the second use is refused.
func TestK2xFrostSignIsOneShot(t *testing.T) {
	ks := fkKeys(t, 98)
	p := ks.ParticipantShares[0]
	c := fkCommit(t, p, 99, 100)
	nonces := FrostNonces{Hiding: c.HidingNonce, Binding: c.BindingNonce}
	comms := []FrostCommitment{c.Commitment}
	if _, err := FrostSign(1, p.Share, ks.GroupPublicKey, nonces, []byte("m"), comms, FrostSignOpts{}); err != nil {
		t.Fatal(err)
	}
	_, err := FrostSign(1, p.Share, ks.GroupPublicKey, nonces, []byte("m"), comms, FrostSignOpts{})
	fkWantErr(t, err, "nonces already used")
}

func TestK2xFrostAggregateRefusesAShareFromANonSigner(t *testing.T) {
	ks, err := FrostTrustedDealerKeygen(2, 2, fkRep(101), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c1 := fkCommit(t, ks.ParticipantShares[0], 102, 103)
	c2 := fkCommit(t, ks.ParticipantShares[1], 104, 105)
	shares := []FrostSigShare{{Identifier: 1, SigShare: fkRep(1)}, {Identifier: 9, SigShare: fkRep(2)}}
	_, err = FrostAggregate([]byte("m"), []FrostCommitment{c1.Commitment, c2.Commitment}, shares, ks.GroupPublicKey, nil, nil)
	fkWantErr(t, err, "share from non-signer")
}
