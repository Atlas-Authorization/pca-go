package pca

import (
	"math/big"
	"testing"
)

// the Ed25519 curve constant d = -121665/121666 mod 2^255-19.
func TestP3xMpcEcDIsTheEd25519Constant(t *testing.T) {
	want, _ := new(big.Int).SetString("37095705934669439343138083508754565189542113879843219016388785533085940283555", 10)
	if mpcEcD.Cmp(want) != 0 {
		t.Fatalf("d = %s", mpcEcD)
	}
}
