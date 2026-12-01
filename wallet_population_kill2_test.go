package pca

import (
	"errors"
	"testing"
)

func TestN6xWalletGaussianDrawErrors(t *testing.T) {
	boom := errors.New("boom")
	// the first draw fails (with a usable value): the error comes back
	if v, err := WalletGaussian(func() (float64, error) { return 0.5, boom }); err != boom || v != 0 {
		t.Fatalf("first draw: %v %v", v, err)
	}
	// a redraw (after a non-positive first draw) fails: the error comes back
	calls := 0
	if v, err := WalletGaussian(func() (float64, error) {
		calls++
		if calls == 1 {
			return 0, nil
		}
		return 0.5, boom
	}); err != boom || v != 0 {
		t.Fatalf("redraw: %v %v", v, err)
	}
}

func TestN6xWalletGaussianSigmaSensitivityRefusal(t *testing.T) {
	if v, err := WalletGaussianSigma(0.5, 0.1, 0); err == nil || v != 0 || err.Error() != "gaussianSigma: sensitivity must be > 0" {
		t.Fatalf("got %v %v", v, err)
	}
}
