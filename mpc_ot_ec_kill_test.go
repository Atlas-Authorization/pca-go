package pca

import (
	"math/big"
	"testing"
)

func TestMpcEcKillFromExtendedRefusals(t *testing.T) {
	one := big.NewInt(1)
	for i := 0; i < 4; i++ {
		args := []*big.Int{one, one, one, one}
		args[i] = nil
		p, err := MpcEcFromExtended(args[0], args[1], args[2], args[3])
		if err == nil || p != nil {
			t.Fatalf("a nil coordinate %d is refused, not dereferenced: %v %v", i, p, err)
		}
	}
	zero := big.NewInt(0)
	if p, err := MpcEcFromExtended(zero, zero, zero, zero); err == nil || p != nil {
		t.Fatalf("Z = 0 is not a point: %v %v", p, err)
	}
	base := MpcEcBase()
	x, y := MpcEcToAffine(base)
	p, err := MpcEcFromExtended(x, y, one, new(big.Int).Mul(x, y))
	if err != nil || !MpcEcEqual(p, base) {
		t.Fatalf("the base point round trips through its extended coordinates: %v", err)
	}
}

func TestMpcSchnorrKillVerifyRefusesIncompleteInput(t *testing.T) {
	y := big.NewInt(12345)
	S := MpcEcMulBase(y)
	ctx := []byte("session")
	proof, err := MpcSchnorrProve(y, S, func() *big.Int { return big.NewInt(777) }, ctx)
	if err != nil || !MpcSchnorrVerify(S, proof, ctx) {
		t.Fatalf("a good proof verifies: %v", err)
	}
	if MpcSchnorrVerify(S, nil, ctx) {
		t.Fatal("a nil proof is refused")
	}
	if MpcSchnorrVerify(S, &MpcSchnorrProof{U: nil, Z: proof.Z}, ctx) {
		t.Fatal("a proof with no commitment is refused")
	}
	if MpcSchnorrVerify(S, &MpcSchnorrProof{U: proof.U, Z: nil}, ctx) {
		t.Fatal("a proof with no response is refused")
	}
	if MpcSchnorrVerify(nil, proof, ctx) {
		t.Fatal("no statement point is refused")
	}
	if MpcSchnorrVerify(S, proof, nil) {
		t.Fatal("an empty session binding is refused")
	}
	if MpcSchnorrVerify(S, &MpcSchnorrProof{U: proof.U, Z: new(big.Int).Neg(big.NewInt(1))}, ctx) {
		t.Fatal("a negative response is refused")
	}
}

func TestMpcEcKillJPtRefusesNonObjects(t *testing.T) {
	_, err := MpcJPt(5)
	if err == nil || err.Error() != "bad point" {
		t.Fatalf("got %v", err)
	}
}
