package pca

import (
	"math/big"
	"testing"
)

func TestExperimentalKillParameterSets(t *testing.T) {
	ps := RaccoonDesign().ParameterSets
	if len(ps) != 2 || ps[0].NistCategory != 1 || ps[1].NistCategory != 3 {
		t.Fatalf("parameter sets: %+v", ps)
	}
}

func TestExperimentalKillShareArguments(t *testing.T) {
	opt := ExperimentalOptIn{IUnderstandThisIsNotProduction: true}
	p := ToyDefaultParams()
	key := []*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(3), big.NewInt(4)}
	one := func(q *big.Int) *big.Int { return big.NewInt(1) }
	for _, bad := range []ToyLatticeParams{{Q: nil, Dim: 4}, {Q: big.NewInt(0), Dim: 4}, {Q: big.NewInt(-7), Dim: 4}} {
		if _, err := AdditiveShareLatticeKey(key, 2, opt, bad, one); err == nil || err.Error() != "additiveShareLatticeKey: q must be positive" {
			t.Fatalf("q %v: %v", bad.Q, err)
		}
	}
	for _, n := range []int{0, -1, 1025} {
		if _, err := AdditiveShareLatticeKey(key, n, opt, p, one); err == nil || err.Error() != "additiveShareLatticeKey: n must be an integer in [1, 1024]" {
			t.Fatalf("n %d: %v", n, err)
		}
	}
	for _, n := range []int{1, 2, 1024} {
		sh, err := AdditiveShareLatticeKey(key, n, opt, p, one)
		if err != nil || len(sh) != n {
			t.Fatalf("n %d: %d shares, %v", n, len(sh), err)
		}
	}
}

func TestExperimentalKillInjectedSamplerIsUsed(t *testing.T) {
	opt := ExperimentalOptIn{IUnderstandThisIsNotProduction: true}
	p := ToyDefaultParams()
	key := []*big.Int{big.NewInt(123), big.NewInt(2), big.NewInt(3), big.NewInt(4)}
	sh, err := AdditiveShareLatticeKey(key, 3, opt, p, func(q *big.Int) *big.Int { return big.NewInt(5) })
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if sh[i].Coeffs[0].Int64() != 5 {
			t.Fatalf("share %d must hold the injected sampler's value: %v", i, sh[i].Coeffs[0])
		}
	}
	if sh[2].Coeffs[0].Int64() != 113 {
		t.Fatalf("the last share absorbs the remainder: %v", sh[2].Coeffs[0])
	}
}

func TestExperimentalKillReconstructRefusesLongShare(t *testing.T) {
	opt := ExperimentalOptIn{IUnderstandThisIsNotProduction: true}
	p := ToyDefaultParams()
	long := make([]*big.Int, p.Dim+1)
	for i := range long {
		long[i] = big.NewInt(1)
	}
	if _, err := ReconstructLatticeKey([]LatticeKeyShare{{Index: 1, Coeffs: long}}, opt, p); err == nil || err.Error() != "reconstructLatticeKey: a share has the wrong dimension" {
		t.Fatalf("a share longer than the dimension must be refused: %v", err)
	}
}
