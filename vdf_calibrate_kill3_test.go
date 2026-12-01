package pca

import (
	"math"
	"math/big"
	"testing"
)

func TestP5xVdfCalibrateModulusBoundary(t *testing.T) {
	for _, n := range []*big.Int{nil, big.NewInt(3), big.NewInt(0)} {
		if _, err := VdfCalibrateSteps(n, 1, 1, 1, vdfKillClock()); err == nil || err.Error() != "calibrateSteps: modulus N must be a bigint > 3" {
			t.Fatalf("modulus %v: %v", n, err)
		}
	}
	if _, err := VdfCalibrateSteps(big.NewInt(4), 1, 1, 1, vdfKillClock()); err != nil {
		t.Fatalf("modulus 4 must be accepted: %v", err)
	}
}

func TestP5xVdfCalibrateAdvantageRefusals(t *testing.T) {
	n := big.NewInt(1000003)
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), 0.5, -2} {
		if _, err := VdfCalibrateSteps(n, 1, 1, bad, vdfKillClock()); err == nil || err.Error() != "calibrateSteps: adversaryAdvantage must be >= 1" {
			t.Fatalf("advantage %v: %v", bad, err)
		}
	}
}
