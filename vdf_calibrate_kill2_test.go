package pca

import (
	"math/big"
	"testing"
)

// The default clock is in milliseconds: calibrating a small modulus measures well over a thousand squarings a second.
func TestN7xVdfCalibrateDefaultClockIsMilliseconds(t *testing.T) {
	r, err := VdfCalibrateSteps(big.NewInt(1000003), 1, 20000, 1, nil)
	if err != nil || r.MeasuredSquaringsPerSecond < 1000 {
		t.Fatalf("%+v %v", r, err)
	}
}
