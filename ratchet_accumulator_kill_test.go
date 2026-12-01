package pca

import (
	"math/big"
	"testing"
)

func TestRatchetAccKillUnitsAcceptsZeroRejectsBool(t *testing.T) {
	n, err := ratchetUnits(float64(0))
	if err != nil || n.Sign() != 0 {
		t.Fatalf("zero is a valid risk: %v %v", n, err)
	}
	if _, err := ratchetUnits(true); err == nil {
		t.Fatal("a bool is not a risk")
	}
	if _, err := ratchetUnits(float64(-1)); err == nil {
		t.Fatal("a negative risk is refused")
	}
}

func TestRatchetAccKillAddCommitmentsRefusesGarbage(t *testing.T) {
	got, err := AddCommitments([]any{"not-a-point"})
	if err == nil || got != "" {
		t.Fatalf("a malformed commitment yields no sum: %q %v", got, err)
	}
}

func TestRatchetAccKillBudgetProofRoundTrip(t *testing.T) {
	risks := []any{float64(3), float64(4)}
	blinds := []*big.Int{big.NewInt(5), big.NewInt(6)}
	var cs []any
	for i, r := range risks {
		c, err := CommitRisk(r, blinds[i])
		if err != nil {
			t.Fatal(err)
		}
		cs = append(cs, c.Commitment)
	}
	sum, err := AddCommitments(cs)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := ProveBudget(risks, blinds, float64(10))
	if err != nil {
		t.Fatalf("a well-formed budget proof: %v", err)
	}
	if !VerifyBudget(sum, float64(10), proof) {
		t.Fatal("the proof verifies at its own ceiling")
	}
	over, err := ProveBudget(risks, blinds, float64(6))
	if err != nil {
		t.Fatal(err)
	}
	if VerifyBudget(sum, float64(6), over) {
		t.Fatal("an over-budget input must not verify")
	}
	if _, err := ProveBudget(risks, []*big.Int{big.NewInt(5), nil}, float64(10)); err == nil {
		t.Fatal("a nil blinding is refused")
	}
}
