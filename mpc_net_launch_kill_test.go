package pca

import "testing"

// mpc_net_launch.go MpcLaunchLocal: zero parties (and no vectors) is refused.
func TestMpcLaunchLocalRefusesZeroParties(t *testing.T) {
	if outs, err := MpcLaunchLocal(MpcLaunchOptions{N: 0, Q: 4}); err == nil {
		t.Fatalf("expected an error, got %v", outs)
	}
}
