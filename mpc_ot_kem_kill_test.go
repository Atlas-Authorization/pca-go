package pca

import (
	"math/big"
	"testing"
)

// lane8FirstDrawShort returns a one-byte draw for the first Bytes call, then draws from a seeded generator.
type lane8FirstDrawShort struct {
	inner MpcOtRandom
	done  bool
}

func (r *lane8FirstDrawShort) Scalar() *big.Int { return r.inner.Scalar() }
func (r *lane8FirstDrawShort) Bytes(n int) []byte {
	if !r.done {
		r.done = true
		return make([]byte, 1)
	}
	return r.inner.Bytes(n)
}

func lane8KemMsgs() []MpcOtPair {
	return []MpcOtPair{{[]byte{1, 2, 3}, []byte{4, 5, 6}}, {[]byte{7, 8, 9}, []byte{10, 11, 12}}}
}

func TestLane8KemEncapsRefusesBadKey(t *testing.T) {
	if _, _, err := mpcKemEncaps([]byte{1, 2, 3}, MpcOtRandomFromSeed(big.NewInt(1))); err == nil {
		t.Fatal("a public key of the wrong size must be refused")
	}
}

func TestLane8KemXorLengthMismatch(t *testing.T) {
	if _, err := mpcKemXor([]byte{1}, []byte{1, 2}); err == nil || err.Error() != "kem-ot: XOR length mismatch" {
		t.Fatalf("%v", err)
	}
	if b, err := mpcKemXor([]byte{3}, []byte{5}); err != nil || len(b) != 1 || b[0] != 6 {
		t.Fatalf("%v %v", b, err)
	}
}

func TestLane8KemPadAndTransferKeyLengthBounds(t *testing.T) {
	ss := make([]byte, 32)
	if _, err := MpcKemOtPad(0, 0, ss, -1); err == nil {
		t.Error("negative pad length")
	}
	if p, err := MpcKemOtPad(0, 0, ss, 1<<20); err != nil || len(p) != 1<<20 {
		t.Errorf("the maximum pad: %v", err)
	}
	if _, err := MpcKemOtPad(0, 0, ss, 1<<20+1); err == nil {
		t.Error("pad over 1 MiB")
	}
	if _, err := MpcHybridTransferKey([]byte("s"), 0, 0, ss, ss, -1); err == nil {
		t.Error("negative key length")
	}
	if k, err := MpcHybridTransferKey([]byte("s"), 0, 0, ss, ss, 1<<20); err != nil || len(k) != 1<<20 {
		t.Errorf("the maximum key: %v", err)
	}
	if _, err := MpcHybridTransferKey([]byte("s"), 0, 0, ss, ss, 1<<20+1); err == nil {
		t.Error("key over 1 MiB")
	}
}

func TestLane8KemReceiveReturnsKeygenFailure(t *testing.T) {
	r := &lane8FirstDrawShort{inner: MpcOtRandomFromSeed(big.NewInt(3))}
	if _, _, err := mpcKemReceive([]int{0}, r); err == nil {
		t.Fatal("the failure of the first key generation must be returned")
	}
}

func TestLane8KemBaseOtDefaultsToSecureRandomAndChecksLengths(t *testing.T) {
	msgs := lane8KemMsgs()
	res, err := MpcKemBaseOT(msgs, []int{0, 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Received[0]) != string(msgs[0][0]) || string(res.Received[1]) != string(msgs[1][1]) {
		t.Errorf("the receiver gets the chosen messages: %v", res.Received)
	}
	uneven := []MpcOtPair{{[]byte{1, 2}, []byte{3}}}
	_, err = MpcKemBaseOT(uneven, []int{0}, MpcOtRandomFromSeed(big.NewInt(2)))
	if err == nil || err.Error() != "kemBaseOtSend (index 0): the two messages must be equal length" {
		t.Errorf("uneven messages: %v", err)
	}
}

func TestLane8HybridBaseOtRefusesUnevenMessages(t *testing.T) {
	uneven := []MpcOtPair{{[]byte{1, 2}, []byte{3}}}
	_, err := MpcHybridBaseOT(uneven, []int{0}, MpcOtRandomFromSeed(big.NewInt(2)), nil)
	if err == nil || err.Error() != "hybridSenderEncrypt (index 0): the two messages must be equal length" {
		t.Errorf("%v", err)
	}
}
