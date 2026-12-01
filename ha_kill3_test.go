package pca

import (
	"errors"
	"math"
	"testing"
)

func TestP1xDegradeModeRefusesANonObjectStatus(t *testing.T) {
	m, err := DegradeMode("x", nil)
	if err == nil || m != "" || err.Error() != "degradeMode: the status is not an object" {
		t.Fatalf("%q %v", m, err)
	}
}

func TestP1xFenceGuardStartsAtOne(t *testing.T) {
	if got := CreateFenceGuard(1).Highest(); got != 1 {
		t.Fatalf("Highest = %d", got)
	}
}

func p1xLeaseStore(clock *float64) *KvLeaseStore {
	return NewKvLeaseStore(CreateMemoryDurableKv(), "k", func() float64 { return *clock })
}

func TestP1xAssertFenceSkewAndFencedSigner(t *testing.T) {
	clock := 1000.0
	st := p1xLeaseStore(&clock)
	r := GuardianAcquireLease(st, "A", 1000, 100)
	lease, _ := r["lease"].(map[string]any)
	if r["ok"] != true || lease == nil {
		t.Fatalf("acquire: %v", r)
	}
	if got := AssertFence(st, lease, 0); got["ok"] != true {
		t.Fatalf("a zero skew is a valid skew: %v", got)
	}
	for _, skew := range []float64{-1, math.NaN(), math.Inf(1)} {
		if got := AssertFence(st, lease, skew); got["ok"] != false || got["reason"] != "stale" {
			t.Fatalf("skew %v: %v", skew, got)
		}
	}
	if got := AssertFence(st, nil, 0); got["reason"] != "stale" {
		t.Fatalf("a nil token: %v", got)
	}

	signs := 0
	sign := func() (any, error) { signs++; return "sig", nil }
	signer := FencedSigner(st, func() map[string]any { return lease }, sign, 100)
	out, err := signer()
	if err != nil || out.Result != "sig" || out.Epoch != 1 || signs != 1 {
		t.Fatalf("the leader signs: %+v %v", out, err)
	}

	// the lease runs out and another guardian takes over: the old leader must neither sign nor be told anything but "stale"
	clock = 5000
	if r2 := GuardianAcquireLease(st, "B", 1000, 100); r2["ok"] != true {
		t.Fatalf("takeover: %v", r2)
	}
	signs = 0
	_, err = signer()
	var fe *FenceError
	if !errors.As(err, &fe) || fe.Reason != "stale" || err.Error() != "fenced: stale" || signs != 0 {
		t.Fatalf("a stale leader is refused before signing: %v signs=%d", err, signs)
	}
	if _, err := FencedSigner(st, func() map[string]any { return nil }, sign, 100)(); !errors.As(err, &fe) || fe.Reason != "no-lease" {
		t.Fatalf("no lease: %v", err)
	}
}
