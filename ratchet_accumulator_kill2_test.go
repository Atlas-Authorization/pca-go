package pca

import (
	"math/big"
	"testing"
)

func TestN3zRiskRangeRoundTrip(t *testing.T) {
	b := big.NewInt(77)
	c, err := CommitRisk(float64(5), b)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := ProveRiskRange(float64(5), b)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyRiskRange(c.Commitment, proof) {
		t.Fatal("a range proof verifies for its own commitment")
	}
	other, err := CommitRisk(float64(6), b)
	if err != nil {
		t.Fatal(err)
	}
	if VerifyRiskRange(other.Commitment, proof) {
		t.Fatal("a range proof does not verify for another value")
	}
	if _, err := ProveRiskRange(float64(5), nil); err == nil || err.Error() != "blinding must be a bigint" {
		t.Fatalf("a nil blinding is refused: %v", err)
	}
	proof["n"] = true
	if VerifyRiskRange(c.Commitment, proof) {
		t.Fatal("a boolean n is refused")
	}
}

func TestN3zSchnorrRefusesANonObjectProof(t *testing.T) {
	for _, p := range []any{"x", nil, 3.0, []any{}} {
		if accVerifySchnorr([]byte("c"), rG, p) {
			t.Fatalf("%v is not a proof", p)
		}
	}
}
