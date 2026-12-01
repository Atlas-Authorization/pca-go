package pca

import (
	"math"
	"strings"
	"testing"
)

func TestK1xIxAtToPpmNonFinite(t *testing.T) {
	for _, x := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if got := ixAtToPpm(x); got != nil {
			t.Errorf("%v: %v", x, got)
		}
	}
	if got := ixAtToPpm(0.5); got != 500000.0 {
		t.Errorf("0.5: %v", got)
	}
}

// A calibration without samples cannot be digested: the failure is returned, not an attestation.
func TestK1xIxAtAttestationReturnsAFailure(t *testing.T) {
	input := map[string]any{"intentRef": "r", "mapDigest": "m", "actionDigest": "ad", "goalCommitment": "gc"}
	opts := map[string]any{"judgeKeys": []any{}, "k": 1.0, "calibration": map[string]any{"alpha": 0.5}}
	att, err := IntentConformanceAttestation(input, nil, opts)
	if att != nil || err == nil || !strings.Contains(err.Error(), "missing member samples") {
		t.Fatalf("got %v %v", att, err)
	}
}
