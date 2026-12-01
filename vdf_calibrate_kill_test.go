package pca

import (
	"math"
	"math/big"
	"testing"
)

func vdfKillClock() func() float64 {
	tick := 0.0
	return func() float64 { tick += 10; return tick } // 10 ms per reading
}

func TestVdfCalibrateKillDesiredSeconds(t *testing.T) {
	n := big.NewInt(1000003)
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), 0, -1} {
		if _, err := VdfCalibrateSteps(n, bad, 10, 1, vdfKillClock()); err == nil || err.Error() != "calibrateSteps: desiredSeconds must be > 0" {
			t.Fatalf("desiredSeconds %v: %v", bad, err)
		}
	}
	// 10 squarings in 10 ms = 1000/s; one second at advantage 1 is 1000 steps; half a second 500
	for want, d := range map[float64]float64{1000: 1, 500: 0.5} {
		r, err := VdfCalibrateSteps(n, d, 10, 1, vdfKillClock())
		if err != nil || r.Steps != want {
			t.Fatalf("desiredSeconds %v: %+v %v", d, r, err)
		}
	}
}

func TestVdfCalibrateKillDefaults(t *testing.T) {
	n := big.NewInt(1000003)
	// sampleSquarings 0 means 50000: 50000 squarings in 10 ms = 5e6/s
	r, err := VdfCalibrateSteps(n, 1, 0, 1, vdfKillClock())
	if err != nil || r.MeasuredSquaringsPerSecond != 5e6 {
		t.Fatalf("default samples: %+v %v", r, err)
	}
	// sampleSquarings 1 stays 1: 1 squaring in 10 ms = 100/s
	r, err = VdfCalibrateSteps(n, 1, 1, 1, vdfKillClock())
	if err != nil || r.MeasuredSquaringsPerSecond != 100 {
		t.Fatalf("one sample: %+v %v", r, err)
	}
	// adversaryAdvantage 0 means 10; 1 stays 1
	r, err = VdfCalibrateSteps(n, 1, 1, 0, vdfKillClock())
	if err != nil || r.AssumedAdversarySquaringsPerSecond != 1000 {
		t.Fatalf("default advantage: %+v %v", r, err)
	}
	r, err = VdfCalibrateSteps(n, 1, 1, 1, vdfKillClock())
	if err != nil || r.AssumedAdversarySquaringsPerSecond != 100 {
		t.Fatalf("advantage 1: %+v %v", r, err)
	}
}

func TestVdfCalibrateKillStepsFloorIsOne(t *testing.T) {
	reads := []float64{-math.MaxFloat64, math.MaxFloat64} // an elapsed time of +Inf measures 0 squarings per second
	i := 0
	clock := func() float64 { v := reads[i]; i++; return v }
	r, err := VdfCalibrateSteps(big.NewInt(1000003), 1, 1, 1, clock)
	if err != nil || r.Steps != 1 || r.MeasuredSquaringsPerSecond != 0 {
		t.Fatalf("%+v %v", r, err)
	}
}
