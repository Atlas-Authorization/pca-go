package pca

import (
	"testing"
)

func TestN3yFrostHashUnknownName(t *testing.T) {
	out, err := FrostHash("H6", []byte("m"))
	if err == nil || out != nil || err.Error() != `frost: unknown hash "H6"` {
		t.Fatalf("got %x %v", out, err)
	}
}

func TestN3yFrostEmptyCommitmentList(t *testing.T) {
	fkWantErr(t, frostValidateCommitments(nil, nil), "empty commitment list")
}

func TestN3yFrostKeygenIdentifierAndCoefficientChecks(t *testing.T) {
	_, err := FrostTrustedDealerKeygen(2, 2, fkRep(1), nil, []int64{1})
	fkWantErr(t, err, "identifiers.length must equal n")
	_, err = FrostTrustedDealerKeygen(2, 2, fkRep(1), [][]byte{make([]byte, 65)}, nil)
	fkWantErr(t, err, "longer than 64 bytes")
}

func TestN3yFrostLambdaNeedsTheIdentifier(t *testing.T) {
	if l, err := frostLambda([]int64{1, 2}, 3); err == nil || l != nil {
		t.Fatalf("an identifier outside the participants: %v %v", l, err)
	}
}

func TestN3yFrostAllZero(t *testing.T) {
	one := make([]byte, 32)
	one[31] = 1
	if !frostAllZero(make([]byte, 32)) || frostAllZero(one) {
		t.Fatal("only an all-zero buffer is zero")
	}
}

func TestN3yFrostCommitRefusesAnOversizedShare(t *testing.T) {
	_, err := FrostCommit(FrostParticipantShare{Identifier: 1, Share: make([]byte, 65)}, fkRep(1), fkRep(2))
	fkWantErr(t, err, "longer than 64 bytes")
}

func TestN3yFrostSignNeedsBothNoncesToMatchTheCommitment(t *testing.T) {
	ks := fkKeys(t, 60)
	p := ks.ParticipantShares[0]
	c := fkCommit(t, p, 61, 62)
	other := fkCommit(t, p, 63, 64)
	_, err := FrostSign(1, p.Share, ks.GroupPublicKey, FrostNonces{Hiding: other.HidingNonce, Binding: c.BindingNonce}, []byte("m"), []FrostCommitment{c.Commitment}, FrostSignOpts{})
	fkWantErr(t, err, "own commitment does not match nonces")
	_, err = FrostSign(1, p.Share, ks.GroupPublicKey, FrostNonces{Hiding: c.HidingNonce, Binding: other.BindingNonce}, []byte("m"), []FrostCommitment{c.Commitment}, FrostSignOpts{})
	fkWantErr(t, err, "own commitment does not match nonces")
}

func TestN3yFrostAggregateRefusesADuplicateShare(t *testing.T) {
	ks, err := FrostTrustedDealerKeygen(2, 2, fkRep(70), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c1 := fkCommit(t, ks.ParticipantShares[0], 71, 72)
	c2 := fkCommit(t, ks.ParticipantShares[1], 73, 74)
	sh := FrostSigShare{Identifier: 1, SigShare: fkRep(1)}
	_, err = FrostAggregate([]byte("m"), []FrostCommitment{c1.Commitment, c2.Commitment}, []FrostSigShare{sh, sh}, ks.GroupPublicKey, nil, nil)
	fkWantErr(t, err, "duplicate signature share")
}

func TestN3yFrostCosignThreshold(t *testing.T) {
	ks := fkKeys(t, 80)
	two := 2
	_, err := FrostCosign(ks.GroupPublicKey, ks.ParticipantShares, []byte("m"), &two)
	fkWantErr(t, err, "quorum of 1 is below the threshold t=2")
}
