package pca

import (
	"math/big"
	"testing"
)

// k1xNthDrawShort returns a one-byte draw for the nth Bytes call (1-based) and delegates otherwise.
type k1xNthDrawShort struct {
	inner MpcOtRandom
	n     int
	calls int
}

func (r *k1xNthDrawShort) Scalar() *big.Int { return r.inner.Scalar() }
func (r *k1xNthDrawShort) Bytes(n int) []byte {
	r.calls++
	if r.calls == r.n {
		return make([]byte, 1)
	}
	return r.inner.Bytes(n)
}

func TestK1xKemReceiveReturnsSecondKeygenFailure(t *testing.T) {
	r := &k1xNthDrawShort{inner: MpcOtRandomFromSeed(big.NewInt(3)), n: 2}
	if _, _, err := mpcKemReceive([]int{0}, r); err == nil {
		t.Fatal("the failure of the second key generation must be returned")
	}
}

func TestK1xKemBaseOtRefusesLengthMismatch(t *testing.T) {
	msgs := []MpcOtPair{{[]byte{1}, []byte{2}}}
	_, err := MpcKemBaseOT(msgs, []int{0, 1}, MpcOtRandomFromSeed(big.NewInt(2)))
	if err == nil || err.Error() != "kemBaseOT: messages/choices length mismatch" {
		t.Fatalf("got %v", err)
	}
}
