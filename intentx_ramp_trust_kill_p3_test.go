package pca

import (
	"math"
	"strings"
	"testing"
)

func TestP3xObservationRefusesNonFiniteValuesByShape(t *testing.T) {
	for name, v := range map[string]float64{"-Inf": math.Inf(-1), "+Inf": math.Inf(1), "NaN": math.NaN()} {
		_, err := IntentSignObservation(ixRtKillObs(map[string]any{"a": v}), ixRtKillSeed())
		if err == nil || !strings.Contains(err.Error(), "values must map paths to numbers or strings") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
