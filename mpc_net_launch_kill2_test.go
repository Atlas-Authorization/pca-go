package pca

import (
	"strings"
	"testing"
)

// mpc_net_launch.go MpcLaunchLocal: an empty Offline means no-dealer, an unknown one is refused before any node starts.
func TestN1xMpcLaunchOfflineModes(t *testing.T) {
	if outs, err := MpcLaunchLocal(MpcLaunchOptions{N: 0, Q: 4}); outs != nil || err == nil || !strings.Contains(err.Error(), "need n >= 1") {
		t.Errorf("default mode reaches the party check: %v %v", outs, err)
	}
	if outs, err := MpcLaunchLocal(MpcLaunchOptions{N: 1, Q: 4, Offline: "bogus"}); outs != nil || err == nil || err.Error() != "MpcLaunchLocal: unknown offline mode" {
		t.Errorf("unknown mode: %v %v", outs, err)
	}
}
