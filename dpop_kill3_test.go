package pca

import (
	"math"
	"testing"
)

// The runner re-adds "a" with expiry 200 at second 101; a store that wrongly accepts exactly that call is caught.
func TestK1xDpopConformanceRunnerSecondSightInputs(t *testing.T) {
	f := n7zRunStore(func() DpopReplayStore {
		return &n7zQuirkStore{quirk: func(k string, exp, now float64) (bool, bool) { return true, k == "a" && exp == 200 && now == 101 }}
	})
	if len(f) != 1 || f[0] != "second sight of the same key returns false" {
		t.Errorf("a at 200/101: %v", f)
	}
}

// The race adds are made at second 100.
func TestK1xDpopConformanceRunnerRaceClock(t *testing.T) {
	f := n7zRunStore(func() DpopReplayStore {
		return &n7zQuirkStore{quirk: func(k string, _, now float64) (bool, bool) { return false, k == "race" && now == 100 }}
	})
	if len(f) != 1 || f[0] != "16 concurrent adds of one key: exactly one wins (got 0)" {
		t.Errorf("race at 100: %v", f)
	}
}

func TestK1xDpopCreateProofRefusesANonFiniteIat(t *testing.T) {
	priv, pub := n7zEdJwks()
	nan := math.NaN()
	tok, err := CreateDpopProof(CreateDpopProofInput{Method: "GET", URL: "https://rs.example/r", PrivateKey: priv, PublicJwk: pub, Iat: &nan})
	if tok != "" || err == nil {
		t.Fatalf("got %q %v", tok, err)
	}
}
