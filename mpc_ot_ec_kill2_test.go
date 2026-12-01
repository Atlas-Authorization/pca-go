package pca

import (
	"math/big"
	"testing"
)

func TestN5xSchnorrRefusesIdentityCommitment(t *testing.T) {
	y := big.NewInt(4242)
	S := MpcEcMulBase(y)
	ctx := []byte("n5x-session")
	U := MpcEcIdentity()
	e := mpcSchnorrChallenge(S, U, ctx)
	z := new(big.Int).Mod(new(big.Int).Mul(e, y), MpcEcL)
	// z*B = U + e*S holds with U the identity, so only the subgroup check refuses it.
	if !MpcEcEqual(MpcEcMulBase(z), MpcEcAdd(U, MpcEcMul(e, S))) {
		t.Fatal("test setup: the equation must hold")
	}
	if MpcSchnorrVerify(S, &MpcSchnorrProof{U: U, Z: z}, ctx) {
		t.Fatal("an identity commitment must be refused")
	}
}
