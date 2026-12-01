package pca

import (
	"errors"
	"math"
	"testing"
)

func TestWalletPopulationKillErrorValuesAreZero(t *testing.T) {
	boom := errors.New("boom")
	calls := 0
	if v, err := WalletGaussian(func() (float64, error) {
		calls++
		if calls == 2 {
			return 0.5, boom
		}
		return 0.5, nil
	}); err != boom || v != 0 {
		t.Fatalf("second draw fails: %v %v", v, err)
	}
	if v, err := WalletGaussianSigma(0.5, 0, 1); err == nil || v != 0 || err.Error() != "gaussianSigma: delta must be in (0, 1)" {
		t.Fatalf("delta: %v %v", v, err)
	}
	if v, err := WalletRRKeepProbability(0); err == nil || v != 0 || err.Error() != "randomized response: epsilon must be > 0" {
		t.Fatalf("epsilon: %v %v", v, err)
	}
	if v, err := WalletRRKeepProbability(math.Inf(1)); err == nil || v != 0 {
		t.Fatalf("infinite epsilon: %v %v", v, err)
	}
	if v, err := WalletDebiasRandomizedResponse(5, 4, 1); err == nil || v != 0 || err.Error() != "debias: bad counts" {
		t.Fatalf("debias: %v %v", v, err)
	}
}
