package pca

import (
	"math/big"
	"testing"
)

// n4xShortAfter turns every draw into a one-byte slice once armed.
type n4xShortAfter struct {
	inner MpcOtRandom
	short bool
}

func (r *n4xShortAfter) Scalar() *big.Int { return r.inner.Scalar() }
func (r *n4xShortAfter) Bytes(n int) []byte {
	if r.short {
		return make([]byte, 1)
	}
	return r.inner.Bytes(n)
}

func TestN4xHybridTransferKeyZeroLengthIsAllowed(t *testing.T) {
	ss := make([]byte, 32)
	if k, err := MpcHybridTransferKey([]byte("s"), 0, 0, ss, ss, 0); err != nil || len(k) != 0 {
		t.Fatalf("zero length: %v %v", k, err)
	}
	if p, err := MpcKemOtPad(0, 0, ss, 0); err != nil || len(p) != 0 {
		t.Fatalf("zero pad: %v %v", p, err)
	}
}

func TestN4xKemMalRefusesUnevenMessages(t *testing.T) {
	uneven := []MpcOtPair{{[]byte{1, 2}, []byte{3}}}
	_, err := MpcKemBaseOtMal(uneven, []int{0}, MpcOtRandomFromSeed(big.NewInt(2)), nil)
	if err == nil || err.Error() != "kemBaseOtMalSend (index 0): the two messages must be equal length" {
		t.Fatalf("got %v", err)
	}
}

// An encapsulation that fails (a short draw) aborts the run with that error.
func TestN4xKemMalRandomReturnsEncapsError(t *testing.T) {
	r := &n4xShortAfter{inner: MpcOtRandomFromSeed(big.NewInt(5))}
	tamper := &MpcKemMalTamper{TamperOpenedKeys: func([]MpcOtPair) { r.short = true }}
	res, err := MpcKemBaseOtMalRandom([]int{0}, r, tamper)
	if err == nil || res != nil {
		t.Fatalf("got %v %v", res, err)
	}
}
