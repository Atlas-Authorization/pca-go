package pca

import (
	"math"
	"testing"
)

func TestN2zCounterToLeafIndexRefusesEveryBadCounter(t *testing.T) {
	for _, c := range []float64{1.5, math.NaN(), math.Inf(1), -1, math.Copysign(0, -1), 9007199254740992} {
		n, err := CounterToLeafIndex(c, 3)
		ce, ok := err.(*CodedError)
		if err == nil || n != 0 || !ok || ce.Code != "leaf_out_of_range" || ce.Msg != "counter must be a non-negative safe integer" {
			t.Fatalf("%v: %d %v", c, n, err)
		}
	}
}

func TestN2zBigOfFloatRefusesNonFinite(t *testing.T) {
	for _, f := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if n, err := bigOfFloat(f); err == nil || n != nil {
			t.Fatalf("%v: %v %v", f, n, err)
		}
	}
	if n, err := bigOfFloat(12); err != nil || n.Int64() != 12 {
		t.Fatalf("12: %v %v", n, err)
	}
}

func TestN2zMemorySpentLeafStoreFirstClaimHasNoPrior(t *testing.T) {
	m := &MemorySpentLeafStore{}
	ok, prior, err := m.Claim("n", "rec-1")
	if !ok || prior != "" || err != nil {
		t.Fatalf("first claim: %v %q %v", ok, prior, err)
	}
	ok, prior, err = m.Claim("n", "rec-2")
	if ok || prior != "rec-1" || err != nil {
		t.Fatalf("second claim: %v %q %v", ok, prior, err)
	}
}

func TestN2zMerkleProofRefusesAnUnhashableLeaf(t *testing.T) {
	mp, err := ratchetMerkleProof([]string{"a", killLoneSurrogate}, 0)
	if err == nil || mp != nil {
		t.Fatalf("got %v %v", mp, err)
	}
}

// A leaf index BigInt cannot read is refused up front, even when the signature carries no nullifier.
func TestN2zVerifyLeafSignatureRefusesAnUnreadableIndex(t *testing.T) {
	st := l2dRatchet(t)
	sig := map[string]any{"edSig": "x", "leafPubKey": "y", "merklePath": map[string]any{"index": 1.5}}
	if VerifyLeafSignature(st.RootCommitment, 1.5, []byte("m"), sig) {
		t.Fatal("accepted")
	}
}
