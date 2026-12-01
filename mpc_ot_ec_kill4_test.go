package pca

import (
	"math/big"
	"testing"
)

func TestP7xSchnorrRefusesAnUnreducedResponse(t *testing.T) {
	y := big.NewInt(12345)
	S := MpcEcMulBase(y)
	ctx := []byte("p7x-session")
	proof, err := MpcSchnorrProve(y, S, func() *big.Int { return big.NewInt(777) }, ctx)
	if err != nil || !MpcSchnorrVerify(S, proof, ctx) {
		t.Fatalf("a good proof verifies: %v", err)
	}
	// z + L satisfies the same group equation (the base has order L), so only the range check refuses it
	big1 := &MpcSchnorrProof{U: proof.U, Z: new(big.Int).Add(proof.Z, MpcEcL)}
	if !MpcEcEqual(MpcEcMulBase(big1.Z), MpcEcMulBase(proof.Z)) {
		t.Fatal("test setup: z+L must satisfy the same equation")
	}
	if MpcSchnorrVerify(S, big1, ctx) {
		t.Fatal("an unreduced response must be refused")
	}
	exactly := &MpcSchnorrProof{U: proof.U, Z: new(big.Int).Set(MpcEcL)}
	if MpcSchnorrVerify(S, exactly, ctx) {
		t.Fatal("a response equal to L must be refused")
	}
}
