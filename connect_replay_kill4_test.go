package pca

import (
	"math"
	"strings"
	"testing"
)

type p5xCounters struct{ calls int }

func (c *p5xCounters) Advance(string, float64) (bool, error) { c.calls++; return true, nil }

func TestP5xGuardExpiryIsExclusiveOfTheLastInstant(t *testing.T) {
	p := lane8Pcactn() // exp 2000
	if v := GuardPcactnReplay(NewInMemoryPcactnReplayStore(10), p, "aud", 2000, nil, false, nil); !v.OK {
		t.Fatalf("now equal to exp is still valid: %+v", v)
	}
	if v := GuardPcactnReplay(NewInMemoryPcactnReplayStore(10), p, "aud", 2001, nil, false, nil); v.OK || v.Code != "expired" || v.Reason != "the PCActn has expired" {
		t.Fatalf("one ms later: %+v", v)
	}
}

func TestP5xGuardLifetimeBoundary(t *testing.T) {
	p := lane8Pcactn()
	p["iat"], p["exp"] = 1000.0, 1000.0+3_600_000
	if v := GuardPcactnReplay(NewInMemoryPcactnReplayStore(10), p, "aud", 1500, nil, false, nil); !v.OK {
		t.Fatalf("a window of exactly one hour: %+v", v)
	}
	p["exp"] = 1000.0 + 3_600_001
	if v := GuardPcactnReplay(NewInMemoryPcactnReplayStore(10), p, "aud", 1500, nil, false, nil); v.OK || v.Code != "malformed" || v.Reason != "iat / exp are not a valid bounded window" {
		t.Fatalf("one ms over an hour: %+v", v)
	}
	if PcactnMaxLifetimeMs != 3_600_000 {
		t.Fatalf("lifetime bound %d", PcactnMaxLifetimeMs)
	}
}

func TestP5xGuardNonceLengthBoundary(t *testing.T) {
	p := lane8Pcactn()
	p["nonce"] = strings.Repeat("n", 128)
	if v := GuardPcactnReplay(NewInMemoryPcactnReplayStore(10), p, "aud", 1500, nil, false, nil); !v.OK {
		t.Fatalf("a nonce of exactly 128 bytes: %+v", v)
	}
	p["nonce"] = strings.Repeat("n", 129)
	if v := GuardPcactnReplay(NewInMemoryPcactnReplayStore(10), p, "aud", 1500, nil, false, nil); v.OK || v.Code != "malformed" {
		t.Fatalf("129 bytes: %+v", v)
	}
}

func TestP5xGuardCounterKeyFailureClosed(t *testing.T) {
	p := lane8Pcactn()
	delete(p, "nonce")
	p["cap_chain"] = []any{map[string]any{"holder": "\xff"}}
	c := &p5xCounters{}
	v := GuardPcactnReplay(NewInMemoryPcactnReplayStore(10), p, "aud", 1500, nil, false, c)
	want := "replay store failed closed: replayKey: every part must be a well-formed string"
	if v.OK || v.Code != "store_unavailable" || v.Reason != want || c.calls != 0 {
		t.Fatalf("%+v calls %d", v, c.calls)
	}
}

func TestP5xConsumeOnceRefusesAnInfiniteNegativeClock(t *testing.T) {
	ok, err := NewInMemoryPcactnReplayStore(5).ConsumeOnce("k", 10, math.Inf(-1))
	if ok || err == nil || err.Error() != "consumeOnce: invalid key or retention horizon" {
		t.Fatalf("%v %v", ok, err)
	}
}
