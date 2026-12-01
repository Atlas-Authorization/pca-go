package pca

import (
	"math"
	"testing"
)

// A non-finite claimedR is refused before anything is signed.
func TestM3xOpenOptimisticRefusesNonFiniteClaimedR(t *testing.T) {
	for _, r := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		_, err := OpenOptimistic(map[string]any{"action": map[string]any{}}, OpenOptimisticOptions{ClaimedR: r}, nil)
		if err == nil || err.Error() != "openOptimistic: claimedR must be finite" {
			t.Errorf("claimedR %v: %v", r, err)
		}
	}
}
