package pca

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	ed "filippo.io/edwards25519"
)

func fkRep(tag byte) []byte { return bytes.Repeat([]byte{tag}, 32) }

func fkKeys(t *testing.T, tag byte) *FrostKeyShares {
	t.Helper()
	ks, err := FrostTrustedDealerKeygen(1, 1, fkRep(tag), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

func fkCommit(t *testing.T, p FrostParticipantShare, h, b byte) *FrostCommitResult {
	t.Helper()
	c, err := FrostCommit(p, fkRep(h), fkRep(b))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func fkWantErr(t *testing.T, err error, sub string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), sub) {
		t.Fatalf("want an error containing %q, got %v", sub, err)
	}
}

func TestFrostKillValidateCommitments(t *testing.T) {
	ks := fkKeys(t, 1)
	good := fkCommit(t, ks.ParticipantShares[0], 2, 3).Commitment
	if err := frostValidateCommitments([]FrostCommitment{good}, nil); err != nil {
		t.Fatalf("a well formed commitment is accepted: %v", err)
	}
	zero := good
	zero.Identifier = 0
	fkWantErr(t, frostValidateCommitments([]FrostCommitment{zero}, nil), "positive safe integer")
	fkWantErr(t, frostValidateCommitments([]FrostCommitment{good, good}, nil), "duplicate commitment identifier 1")
	badH := good
	badH.Hiding = good.Hiding[:31]
	fkWantErr(t, frostValidateCommitments([]FrostCommitment{badH}, nil), "point must be 32 bytes")
	badB := good
	badB.Binding = good.Binding[:31]
	fkWantErr(t, frostValidateCommitments([]FrostCommitment{badB}, nil), "point must be 32 bytes")
}

func TestFrostKillKeygenCoefficientsAndScalars(t *testing.T) {
	// fewer coefficients than t-1: the missing one is drawn at random, the given one is used
	ks, err := FrostTrustedDealerKeygen(3, 3, fkRep(4), [][]byte{fkRep(5)}, nil)
	if err != nil || len(ks.GroupCommitment) != 3 {
		t.Fatalf("got %v %v", ks, err)
	}
	want, err := FrostVerifyingShare(fkRep(5))
	if err != nil || !bytes.Equal(ks.GroupCommitment[1], want) {
		t.Fatalf("the supplied coefficient is used: %v", err)
	}
	if ks, err := FrostTrustedDealerKeygen(1, 1, make([]byte, 65), nil, nil); err == nil || ks != nil {
		t.Fatalf("a secret over 64 bytes is refused: %v %v", ks, err)
	}
	if _, err := FrostVerifyingShare(make([]byte, 65)); err == nil {
		t.Fatal("a share over 64 bytes is refused")
	}
}

func TestFrostKillSignRefusals(t *testing.T) {
	ks := fkKeys(t, 6)
	p := ks.ParticipantShares[0]
	c := fkCommit(t, p, 7, 8)
	comms := []FrostCommitment{c.Commitment}
	_, err := FrostSign(1, p.Share, ks.GroupPublicKey, FrostNonces{Hiding: c.HidingNonce, Binding: c.HidingNonce}, []byte("m"), comms, FrostSignOpts{})
	fkWantErr(t, err, "hiding and binding nonce must differ")
	_, err = FrostSign(1, make([]byte, 65), ks.GroupPublicKey, FrostNonces{Hiding: c.HidingNonce, Binding: c.BindingNonce}, []byte("m"), comms, FrostSignOpts{})
	fkWantErr(t, err, "longer than 64 bytes")
}

// The one-shot registry evicts only when it holds MORE than the cap.
func TestFrostKillSpentRegistryEvictsPastTheCapOnly(t *testing.T) {
	frostSpent.Lock()
	oldSet, oldOrder := frostSpent.set, frostSpent.order
	frostSpent.set = map[string]struct{}{}
	frostSpent.order = nil
	for i := 0; i < FrostSpentCommitmentCap-2; i++ {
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
	ks := fkKeys(t, 15)
	p := ks.ParticipantShares[0]
	c := fkCommit(t, p, 16, 17)
	if _, err := FrostSign(1, p.Share, ks.GroupPublicKey, FrostNonces{Hiding: c.HidingNonce, Binding: c.BindingNonce}, []byte("m"), []FrostCommitment{c.Commitment}, FrostSignOpts{}); err != nil {
		t.Fatal(err)
	}
	frostSpent.Lock()
	n := len(frostSpent.order)
	_, oldest := frostSpent.set["x0"]
	frostSpent.Unlock()
	if n != FrostSpentCommitmentCap || !oldest {
		t.Fatalf("at the cap nothing is evicted: %d entries, oldest kept %v", n, oldest)
	}
}

func fkManualShare(t *testing.T, id int64, tag byte) (bool, []byte) {
	t.Helper()
	ks := fkKeys(t, tag)
	share := ks.ParticipantShares[0]
	gpk := ks.GroupPublicKey
	res := fkCommit(t, FrostParticipantShare{Identifier: id, Share: share.Share}, tag+1, tag+2)
	lst := []FrostCommitment{res.Commitment}
	msg := []byte("m")
	bf := frostBindingFactors(gpk, lst, msg)
	r, err := frostGroupCommitment(lst, bf)
	if err != nil {
		t.Fatal(err)
	}
	c := frostH2S(append(append(r.Bytes(), gpk...), msg...))
	hiding, _ := frostReduce(res.HidingNonce)
	binding, _ := frostReduce(res.BindingNonce)
	sk, _ := frostReduce(share.Share)
	lam, err := frostLambda([]int64{id}, id)
	if err != nil {
		t.Fatal(err)
	}
	z := ed.NewScalar().MultiplyAdd(binding, bf[id], hiding)
	z = ed.NewScalar().MultiplyAdd(ed.NewScalar().Multiply(lam, sk), c, z)
	return FrostVerifySigShare(id, share.PublicKey, res.Commitment, FrostSigShare{Identifier: id, SigShare: z.Bytes()}, lst, gpk, msg), z.Bytes()
}

func TestFrostKillVerifySigShareValidatesCommitments(t *testing.T) {
	if ok, _ := fkManualShare(t, 1, 20); !ok {
		t.Fatal("a share computed by the protocol equations verifies")
	}
	if ok, _ := fkManualShare(t, 0, 30); ok {
		t.Fatal("a commitment set with a non-positive identifier is refused")
	}
}

func TestFrostKillAggregateChecksTheGroupKeyAndTheSignature(t *testing.T) {
	ka, kb := fkKeys(t, 40), fkKeys(t, 41)
	p := ka.ParticipantShares[0]
	c := fkCommit(t, p, 42, 43)
	comms := []FrostCommitment{c.Commitment}
	msg := []byte("m")
	_, err := FrostAggregate(msg, comms, []FrostSigShare{{Identifier: 1, SigShare: fkRep(1)}}, make([]byte, 31), nil, nil)
	fkWantErr(t, err, "point must be 32 bytes")
	// the share is valid against its own verifying share, but the group key is another key: the aggregate cannot verify
	s, err := FrostSign(1, p.Share, kb.GroupPublicKey, FrostNonces{Hiding: c.HidingNonce, Binding: c.BindingNonce}, msg, comms, FrostSignOpts{})
	if err != nil {
		t.Fatal(err)
	}
	vs := []FrostVerificationShare{{Identifier: 1, PublicKey: p.PublicKey}}
	sig, err := FrostAggregate(msg, comms, []FrostSigShare{*s}, kb.GroupPublicKey, vs, nil)
	if err == nil || sig != nil || !strings.Contains(err.Error(), "aggregate signature does not verify") {
		t.Fatalf("got %x %v", sig, err)
	}
}

func TestFrostKillCosignQuorumChecks(t *testing.T) {
	ks := fkKeys(t, 50)
	_, err := FrostCosign(ks.GroupPublicKey, nil, []byte("m"), nil)
	fkWantErr(t, err, "empty signing quorum")
	p := ks.ParticipantShares[0]
	_, err = FrostCosign(ks.GroupPublicKey, []FrostParticipantShare{p, p}, []byte("m"), nil)
	fkWantErr(t, err, "duplicate participant 1 in quorum")
}
