package pca

import "testing"

// The early exit (|dl-1| < 1e-15) must stop the loop: running all 300 iterations moves h by about 1e-14 relative.
func TestWalletK15xBetacfEarlyExitDiffersFromFullRun(t *testing.T) {
	for _, c := range [][3]float64{{2, 3, 0.3}, {0.5, 0.5, 0.5}, {10, 20, 0.4}, {1.5, 7, 0.2}} {
		early := k8xBetacf(c[0], c[1], c[2], 300, true)
		full := k8xBetacf(c[0], c[1], c[2], 300, false)
		if early == full {
			t.Fatalf("%v: precondition: the full run must differ from the early exit", c)
		}
		if got := WalletBetacf(c[0], c[1], c[2]); got != early || got == full {
			t.Fatalf("%v: got %v early %v full %v", c, got, early, full)
		}
	}
}
