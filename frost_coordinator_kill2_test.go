package pca

import (
	"encoding/json"
	"math"
	"testing"
)

func TestP7xTruthy(t *testing.T) {
	for _, c := range []struct {
		v    any
		want bool
	}{
		{nil, false}, {false, false}, {true, true}, {"", false}, {"x", true}, {"0", true},
		{0.0, false}, {1.0, true}, {-1.0, true}, {0.5, true}, {math.NaN(), false}, {json.Number("0"), false}, {json.Number("2"), true},
		{map[string]any{}, true}, {[]any{}, true},
	} {
		if got := truthy(c.v); got != c.want {
			t.Errorf("truthy(%#v) = %v, want %v", c.v, got, c.want)
		}
	}
}

func TestP7xCoordinatorTimeoutBounds(t *testing.T) {
	tr, vs := fckSigner(t, 1, nil)
	opts := func(ms float64) NetworkCoordinatorOptions {
		return NetworkCoordinatorOptions{GroupPublicKey: fssBase().GroupPublicKey, Threshold: 1, Signers: []SignerTransport{tr},
			VerificationShares: []FrostVerificationShare{vs}, TimeoutMs: &ms}
	}
	if _, err := NewNetworkCoordinator(opts(0)); err == nil {
		t.Error("a zero timeout is refused")
	}
	if _, err := NewNetworkCoordinator(opts(-1)); err == nil {
		t.Error("a negative timeout is refused")
	}
	if _, err := NewNetworkCoordinator(opts(1)); err != nil {
		t.Errorf("a 1 ms timeout is accepted: %v", err)
	}
}

func TestP7xCoordinatorStartsTheClockOnlyForAPositiveWindow(t *testing.T) {
	tr, vs := fckSigner(t, 1, nil)
	var asked []float64
	timer := func(ms float64) (<-chan struct{}, func()) {
		asked = append(asked, ms)
		return make(chan struct{}), func() {}
	}
	c := fckCoordinator(t, 1, []SignerTransport{tr}, []FrostVerificationShare{vs}, nil, timer)
	for _, w := range []float64{0, -5, math.NaN(), math.Inf(1)} {
		w := w
		if _, err := c.Sign(nil, nil, nil, &w); err == nil {
			t.Fatalf("a nil message is refused (window %v)", w)
		}
	}
	if len(asked) != 0 {
		t.Fatalf("no clock for a non-positive or non-finite window: %v", asked)
	}
	one := 1.0
	if _, err := c.Sign(nil, nil, nil, &one); err == nil {
		t.Fatal("a nil message is refused")
	}
	if len(asked) != 1 || asked[0] != 1 {
		t.Fatalf("a 1 ms window starts the clock: %v", asked)
	}
}

func TestP7xCoordinatorDefaultSessionID(t *testing.T) {
	tr, vs := fckSigner(t, 1, func(resp map[string]any) { resp["ok"] = false; resp["reason"] = "nope" })
	c, err := NewNetworkCoordinator(NetworkCoordinatorOptions{GroupPublicKey: fssBase().GroupPublicKey, Threshold: 1,
		Signers: []SignerTransport{tr}, VerificationShares: []FrostVerificationShare{vs}})
	if err != nil {
		t.Fatal(err)
	}
	id, err := c.newID()
	if err != nil || id == "" {
		t.Fatalf("the default session id: %q %v", id, err)
	}
	other, _ := c.newID()
	if other == id {
		t.Fatal("session ids are random")
	}
	if _, err := c.Sign([]byte("m"), nil, nil, nil); err == nil {
		t.Fatal("a refused round 1 fails the session")
	}
}
