package pca

import (
	"bytes"
	"strconv"
	"testing"

	ed "filippo.io/edwards25519"
)

// Coefficients that are not supplied are drawn at random: none of them is the zero scalar (the identity commitment).
func TestP8xFrostKeygenDrawsRandomCoefficients(t *testing.T) {
	ks, err := FrostTrustedDealerKeygen(3, 3, fkRep(4), nil, nil)
	if err != nil || len(ks.GroupCommitment) != 3 {
		t.Fatalf("%v %v", ks, err)
	}
	identity := ed.NewIdentityPoint().Bytes()
	for i, c := range ks.GroupCommitment {
		if bytes.Equal(c, identity) {
			t.Fatalf("coefficient %d commitment is the identity", i)
		}
	}
}

func TestP8xFrostSignRefusals(t *testing.T) {
	ks := fkKeys(t, 110)
	p := ks.ParticipantShares[0]
	c := fkCommit(t, p, 111, 112)
	comms := []FrostCommitment{c.Commitment}
	good := FrostNonces{Hiding: c.HidingNonce, Binding: c.BindingNonce}
	m := []byte("m")

	_, err := FrostSign(0, p.Share, ks.GroupPublicKey, good, m, comms, FrostSignOpts{})
	fkWantErr(t, err, "positive safe integer")

	_, err = FrostSign(1, p.Share, ks.GroupPublicKey, FrostNonces{Hiding: make([]byte, 32), Binding: c.BindingNonce}, m, comms, FrostSignOpts{})
	fkWantErr(t, err, "zero/zeroized nonce")
	_, err = FrostSign(1, p.Share, ks.GroupPublicKey, FrostNonces{Hiding: c.HidingNonce, Binding: make([]byte, 32)}, m, comms, FrostSignOpts{})
	fkWantErr(t, err, "zero/zeroized nonce")

	_, err = FrostSign(1, p.Share, ks.GroupPublicKey, good, m, comms, FrostSignOpts{VerificationShare: make([]byte, 31)})
	fkWantErr(t, err, "point must be 32 bytes")
}

// The first verification share listed for an identifier is the one used.
func TestP8xFrostSignUsesTheFirstVerificationShareOfAnIdentifier(t *testing.T) {
	ks := fkKeys(t, 113)
	p := ks.ParticipantShares[0]
	other := fkKeys(t, 114).ParticipantShares[0]
	c := fkCommit(t, p, 115, 116)
	o := FrostSignOpts{VerificationShares: []FrostVerificationShare{{Identifier: 1, PublicKey: p.PublicKey}, {Identifier: 1, PublicKey: other.PublicKey}}}
	s, err := FrostSign(1, p.Share, ks.GroupPublicKey, FrostNonces{Hiding: c.HidingNonce, Binding: c.BindingNonce}, []byte("m"), []FrostCommitment{c.Commitment}, o)
	if err != nil || s == nil {
		t.Fatalf("%v %v", s, err)
	}
}

// Past the cap the oldest spent commitment is evicted, one entry per surplus entry, oldest first.
func TestP8xFrostSpentRegistryEvictsTheOldestFirst(t *testing.T) {
	frostSpent.Lock()
	oldSet, oldOrder := frostSpent.set, frostSpent.order
	frostSpent.set = map[string]struct{}{}
	frostSpent.order = nil
	for i := 0; i < FrostSpentCommitmentCap-1; i++ {
		k := "x" + strconv.Itoa(i)
		frostSpent.set[k] = struct{}{}
		frostSpent.order = append(frostSpent.order, k)
	}
	frostSpent.Unlock()
	defer func() {
		frostSpent.Lock()
		frostSpent.set, frostSpent.order = oldSet, oldOrder
		frostSpent.Unlock()
	}()
	ks := fkKeys(t, 117)
	p := ks.ParticipantShares[0]
	c := fkCommit(t, p, 118, 119)
	if _, err := FrostSign(1, p.Share, ks.GroupPublicKey, FrostNonces{Hiding: c.HidingNonce, Binding: c.BindingNonce}, []byte("m"), []FrostCommitment{c.Commitment}, FrostSignOpts{}); err != nil {
		t.Fatal(err)
	}
	frostSpent.Lock()
	n, sn := len(frostSpent.order), len(frostSpent.set)
	_, hasOldest := frostSpent.set["x0"]
	_, hasNext := frostSpent.set["x1"]
	first := frostSpent.order[0]
	frostSpent.Unlock()
	if n != FrostSpentCommitmentCap || sn != FrostSpentCommitmentCap || hasOldest || !hasNext || first != "x1" {
		t.Fatalf("order %d set %d oldest kept %v next kept %v first %q", n, sn, hasOldest, hasNext, first)
	}
}

func TestP8xFrostAggregateNeedsOneShareForEachCommitment(t *testing.T) {
	ks, err := FrostTrustedDealerKeygen(2, 2, fkRep(120), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c1 := fkCommit(t, ks.ParticipantShares[0], 121, 122)
	c2 := fkCommit(t, ks.ParticipantShares[1], 123, 124)
	_, err = FrostAggregate([]byte("m"), []FrostCommitment{c1.Commitment, c2.Commitment}, []FrostSigShare{{Identifier: 1, SigShare: fkRep(1)}}, ks.GroupPublicKey, nil, nil)
	fkWantErr(t, err, "need exactly one signature share per commitment")
}

func TestP8xFrostCosignQuorumValidation(t *testing.T) {
	zero := FrostParticipantShare{Identifier: 0, Share: fkRep(1)}
	_, err := FrostCosign(fkKeys(t, 125).GroupPublicKey, []FrostParticipantShare{zero}, []byte("m"), nil)
	fkWantErr(t, err, "positive safe integer")
	// the identifier is checked before duplicates are
	_, err = FrostCosign(fkKeys(t, 125).GroupPublicKey, []FrostParticipantShare{zero, zero}, []byte("m"), nil)
	fkWantErr(t, err, "positive safe integer")
	big := FrostParticipantShare{Identifier: 1, Share: make([]byte, 65)}
	sig, err := FrostCosign(fkKeys(t, 125).GroupPublicKey, []FrostParticipantShare{big}, []byte("m"), nil)
	fkWantErr(t, err, "longer than 64 bytes")
	if sig != nil {
		t.Fatalf("%x", sig)
	}
}
