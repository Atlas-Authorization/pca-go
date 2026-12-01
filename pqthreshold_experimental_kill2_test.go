package pca

import (
	"math/big"
	"testing"
)

func TestM6xToyDefaultModulusIsTheMLDSAPrime(t *testing.T) {
	p := ToyDefaultParams()
	if p.Q.Cmp(big.NewInt(8380417)) != 0 || p.Dim != 4 {
		t.Fatalf("got %v %d", p.Q, p.Dim)
	}
}

func TestM6xLatticeSharingNeedsTheOptIn(t *testing.T) {
	p := ToyDefaultParams()
	key := []*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(3), big.NewInt(4)}
	if sh, err := AdditiveShareLatticeKey(key, 2, ExperimentalOptIn{}, p, nil); err == nil || sh != nil {
		t.Fatalf("sharing without the opt-in: %v %v", sh, err)
	}
	if k, err := ReconstructLatticeKey([]LatticeKeyShare{{Index: 1, Coeffs: key}}, ExperimentalOptIn{}, p); err == nil || k != nil {
		t.Fatalf("reconstructing without the opt-in: %v %v", k, err)
	}
	opt := ExperimentalOptIn{IUnderstandThisIsNotProduction: true}
	if _, err := AdditiveShareLatticeKey(key[:3], 2, opt, p, nil); err == nil || err.Error() != "additiveShareLatticeKey: key must have 4 coefficients" {
		t.Fatalf("short key: %v", err)
	}
}

// The n shares sum to the key mod q for every n, including a key outside [0, q); the last share absorbs the remainder.
func TestM6xLatticeShareRoundTrip(t *testing.T) {
	opt := ExperimentalOptIn{IUnderstandThisIsNotProduction: true}
	p := ToyDefaultParams()
	key := []*big.Int{big.NewInt(1), big.NewInt(8380417 + 9), big.NewInt(-3), big.NewInt(0)}
	want := []int64{1, 9, 8380414, 0}
	for _, n := range []int{1, 2, 5} {
		sh, err := AdditiveShareLatticeKey(key, n, opt, p, func(q *big.Int) *big.Int { return big.NewInt(8380416) })
		if err != nil {
			t.Fatal(err)
		}
		got, err := ReconstructLatticeKey(sh, opt, p)
		if err != nil {
			t.Fatal(err)
		}
		for c := range want {
			if got[c].Int64() != want[c] {
				t.Fatalf("n=%d coefficient %d: got %v want %d", n, c, got[c], want[c])
			}
		}
		for i, s := range sh {
			if s.Index != i+1 || len(s.Coeffs) != 4 {
				t.Fatalf("share %d: %+v", i, s)
			}
		}
	}
}

func TestM6xLatticeReconstructRefusals(t *testing.T) {
	opt := ExperimentalOptIn{IUnderstandThisIsNotProduction: true}
	p := ToyDefaultParams()
	good := []*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(3), big.NewInt(4)}
	for name, c := range map[string]struct {
		shares []LatticeKeyShare
		params ToyLatticeParams
		msg    string
	}{
		"bad q":     {[]LatticeKeyShare{{Index: 1, Coeffs: good}}, ToyLatticeParams{Q: nil, Dim: 4}, "reconstructLatticeKey: q must be positive"},
		"zero q":    {[]LatticeKeyShare{{Index: 1, Coeffs: good}}, ToyLatticeParams{Q: big.NewInt(0), Dim: 4}, "reconstructLatticeKey: q must be positive"},
		"no shares": {nil, p, "reconstructLatticeKey: need at least one share"},
		"duplicate": {[]LatticeKeyShare{{Index: 1, Coeffs: good}, {Index: 1, Coeffs: good}}, p, "reconstructLatticeKey: duplicate share index"},
		"short":     {[]LatticeKeyShare{{Index: 1, Coeffs: good[:3]}}, p, "reconstructLatticeKey: a share has the wrong dimension"},
		"nil coeff": {[]LatticeKeyShare{{Index: 1, Coeffs: []*big.Int{big.NewInt(1), nil, big.NewInt(3), big.NewInt(4)}}}, p, "reconstructLatticeKey: a share has the wrong dimension"},
	} {
		if k, err := ReconstructLatticeKey(c.shares, opt, c.params); err == nil || k != nil || err.Error() != c.msg {
			t.Errorf("%s: %v %v", name, k, err)
		}
	}
}
