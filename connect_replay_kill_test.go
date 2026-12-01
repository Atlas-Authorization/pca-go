package pca

import (
	"math"
	"strings"
	"testing"
)

type lane8RecStore struct {
	retain, now float64
	calls       int
}

func (s *lane8RecStore) ConsumeOnce(key string, retainUntilMs, nowMs float64) (bool, error) {
	s.retain, s.now = retainUntilMs, nowMs
	s.calls++
	return true, nil
}

func lane8Pcactn() map[string]any {
	return map[string]any{"cap_chain": []any{map[string]any{"holder": "h"}}, "grant_ref": "g", "aud": "aud",
		"iat": 1000.0, "exp": 2000.0, "counter": 1.0, "nonce": "n"}
}

func TestLane8ReplaySafeNonNeg(t *testing.T) {
	if f, ok := replaySafeNonNeg(0.0); !ok || f != 0 || math.Signbit(f) {
		t.Errorf("zero is a valid non-negative integer: %v %v", f, ok)
	}
	if _, ok := replaySafeNonNeg(math.Copysign(0, -1)); ok {
		t.Error("negative zero is refused")
	}
	if _, ok := replaySafeNonNeg(-1.0); ok {
		t.Error("-1 is refused")
	}
	if f, ok := replaySafeNonNeg(1.0); !ok || f != 1 {
		t.Error("1 is valid")
	}
	if _, ok := replaySafeNonNeg(1.5); ok {
		t.Error("a fraction is refused")
	}
}

func TestLane8GuardSkewZeroIsHonoured(t *testing.T) {
	zero := 0.0
	p := lane8Pcactn()
	st := NewInMemoryPcactnReplayStore(10)
	v := GuardPcactnReplay(st, p, "aud", 999, &zero, false, nil)
	if v.OK || v.Code != "not_yet_valid" {
		t.Errorf("with a zero skew an iat one ms ahead is in the future: %+v", v)
	}
	if v := GuardPcactnReplay(st, p, "aud", 999, nil, false, nil); !v.OK {
		t.Errorf("the default skew admits it: %+v", v)
	}
}

func TestLane8GuardComponentLengthBoundary(t *testing.T) {
	st := NewInMemoryPcactnReplayStore(10)
	p := lane8Pcactn()
	p["grant_ref"] = strings.Repeat("g", ConnectReplayMaxComponentLen)
	if v := GuardPcactnReplay(st, p, "aud", 1500, nil, false, nil); !v.OK {
		t.Errorf("a component of exactly the maximum length: %+v", v)
	}
	p["grant_ref"] = strings.Repeat("g", ConnectReplayMaxComponentLen+1)
	if v := GuardPcactnReplay(st, p, "aud", 1500, nil, false, nil); v.OK || v.Code != "malformed" {
		t.Errorf("one byte over: %+v", v)
	}
}

func TestLane8GuardRetentionHorizon(t *testing.T) {
	st := NewInMemoryPcactnReplayStore(10)
	p := lane8Pcactn()
	exp := replayMaxSafe - PcactnMaxSkewMs
	p["iat"], p["exp"] = exp-1000, exp
	if v := GuardPcactnReplay(st, p, "aud", exp, nil, false, nil); !v.OK {
		t.Errorf("exp + skew exactly the largest safe integer: %+v", v)
	}
	p["exp"] = exp + 1
	if v := GuardPcactnReplay(st, p, "aud", exp, nil, false, nil); v.OK || v.Code != "malformed" || !strings.Contains(v.Reason, "retention horizon") {
		t.Errorf("one past: %+v", v)
	}
	rec := &lane8RecStore{}
	two := 250.0
	if v := GuardPcactnReplay(rec, lane8Pcactn(), "aud", 1500, &two, false, nil); !v.OK || rec.calls != 1 {
		t.Fatalf("%+v", v)
	}
	if rec.retain != 2250 || rec.now != 1500 {
		t.Errorf("the nonce is retained until exp + skew: %v %v", rec.retain, rec.now)
	}
}

func TestLane8GuardReplayKeyFailureClosed(t *testing.T) {
	p := lane8Pcactn()
	p["cap_chain"] = []any{map[string]any{"holder": "\xff"}}
	v := GuardPcactnReplay(NewInMemoryPcactnReplayStore(10), p, "aud", 1500, nil, false, nil)
	want := "replay store failed closed: replayKey: every part must be a well-formed string"
	if v.OK || v.Code != "store_unavailable" || v.Reason != want {
		t.Errorf("%+v", v)
	}
}

func TestLane8StoreSizeLimitDefaultsOnlyWhenNonPositive(t *testing.T) {
	st := NewInMemoryPcactnReplayStore(1)
	if ok, err := st.ConsumeOnce("a", 1000, 0); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, err := st.ConsumeOnce("b", 1000, 0); ok || err == nil || err.Error() != "replay store full of live entries" {
		t.Errorf("a store of one entry is full: %v %v", ok, err)
	}
	if NewInMemoryPcactnReplayStore(0).max != 100_000 || NewInMemoryPcactnReplayStore(-3).max != 100_000 {
		t.Error("a non-positive limit means the default")
	}
}

func TestLane8StoreConsumeOnceRefusals(t *testing.T) {
	nan, inf := math.NaN(), math.Inf(1)
	for _, c := range []struct {
		name         string
		key          string
		retain, now  float64
		wantRefusing bool
	}{
		{"empty key", "", 10, 0, true},
		{"nan horizon", "k", nan, 0, true},
		{"infinite horizon", "k", inf, 0, true},
		{"nan clock", "k", 10, nan, true},
		{"infinite clock", "k", 10, inf, true},
		{"horizon before now", "k", 9, 10, true},
		{"horizon at now", "k", 10, 10, false},
	} {
		ok, err := NewInMemoryPcactnReplayStore(5).ConsumeOnce(c.key, c.retain, c.now)
		if c.wantRefusing && (ok || err == nil || err.Error() != "consumeOnce: invalid key or retention horizon") {
			t.Errorf("%s: %v %v", c.name, ok, err)
		}
		if !c.wantRefusing && (!ok || err != nil) {
			t.Errorf("%s: %v %v", c.name, ok, err)
		}
	}
}

func TestLane8StorePruneOnlyForNewKeysWhenFull(t *testing.T) {
	// an expired key being consumed again does not prune the others
	st := NewInMemoryPcactnReplayStore(3)
	st.ConsumeOnce("a", 100, 0)
	st.ConsumeOnce("c", 120, 0)
	st.ConsumeOnce("b", 1000, 0)
	if ok, err := st.ConsumeOnce("a", 200, 150); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if st.Size() != 3 {
		t.Errorf("re-consuming a known key prunes nothing: size %d", st.Size())
	}
	// a new key in a full store prunes expired ones first
	st = NewInMemoryPcactnReplayStore(1)
	st.ConsumeOnce("a", 100, 0)
	if ok, err := st.ConsumeOnce("b", 1000, 150); !ok || err != nil || st.Size() != 1 {
		t.Errorf("expired entries make room: %v %v %d", ok, err, st.Size())
	}
	// and a store of live entries is full
	st = NewInMemoryPcactnReplayStore(1)
	st.ConsumeOnce("a", 1000, 0)
	if ok, err := st.ConsumeOnce("b", 1000, 150); ok || err == nil || st.Size() != 1 {
		t.Errorf("live entries do not: %v %v %d", ok, err, st.Size())
	}
}

func TestLane8StoreAdvanceRefusals(t *testing.T) {
	for _, c := range []struct {
		stream  string
		counter float64
	}{{"", 1}, {"s", math.NaN()}, {"s", -1}, {"s", 1.5}, {"s", replayMaxSafe + 2}, {"s", math.Inf(1)}} {
		ok, err := NewInMemoryPcactnReplayStore(5).Advance(c.stream, c.counter)
		if ok || err == nil || err.Error() != "advance: invalid stream or counter" {
			t.Errorf("%q %v: %v %v", c.stream, c.counter, ok, err)
		}
	}
	st := NewInMemoryPcactnReplayStore(5)
	if ok, err := st.Advance("s", 0); !ok || err != nil {
		t.Errorf("counter 0 starts a stream: %v %v", ok, err)
	}
}
