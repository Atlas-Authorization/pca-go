package pca

import (
	"errors"
	"testing"
)

// A value whose conversion panics: the verifier reports a malformed beacon instead of crashing.
type bvkPanicNow struct{}

func (bvkPanicNow) MarshalJSON() ([]byte, error) { panic("boom") }

func bvkCheck(kp *KeyPair) map[string]any {
	return map[string]any{"issuers": []any{kp.Public}, "now": float64(goCBeaconIat + 1000), "instance": "inst"}
}

func TestBeaconValueVerifyRecoversFromPanic(t *testing.T) {
	kp, _ := NewKeyPair()
	b := goCSignBeacon(t, kp, nil)
	if v := VerifyLivenessBeaconValue(b, bvkCheck(kp)); !v.OK {
		t.Fatalf("valid beacon: %+v", v)
	}
	chk := bvkCheck(kp)
	chk["now"] = bvkPanicNow{}
	if v := VerifyLivenessBeaconValue(b, chk); v.OK || v.Reason != "malformed beacon" {
		t.Fatalf("panic: %+v", v)
	}
}

func TestBeaconIsFrozenLivenessValueNeedsList(t *testing.T) {
	kp, _ := NewKeyPair()
	frozen, err := IsFrozenLivenessValue("nope", bvkCheck(kp))
	if err == nil || err.Error() != "beacons.some is not a function" || frozen {
		t.Fatalf("got %v %v", frozen, err)
	}
}

func TestBeaconAcceptValueStore(t *testing.T) {
	kp, _ := NewKeyPair()
	chk := bvkCheck(kp)
	acc := func(kv AtomicKV, seq int) BeaconVerdict {
		a, _ := NewBeaconAcceptor(kv)
		return a.AcceptValue(goCSignBeacon(t, kp, map[string]any{"seq": seq}), chk)
	}
	// a store that panics refuses the beacon
	pan := goCBeaconKV{func(string, func([]byte) []byte) error { panic("boom") }}
	if v := acc(pan, 3); v.OK || v.Reason != "beacon state unavailable" {
		t.Errorf("store panic: %+v", v)
	}
	// a store that errors refuses it
	boom := goCBeaconKV{func(string, func([]byte) []byte) error { return errors.New("boom") }}
	if v := acc(boom, 3); v.OK || v.Reason != "beacon state unavailable" {
		t.Errorf("store error: %+v", v)
	}
	// a store that never calls back decides nothing: not a replay, not junk
	idle := goCBeaconKV{func(string, func([]byte) []byte) error { return nil }}
	if v := acc(idle, 3); !v.OK {
		t.Errorf("no callback: %+v", v)
	}
	for _, c := range []struct {
		name, prev string
		seq        int
		want       string
	}{
		{"lower", "5", 6, ""},
		{"equal", "5", 5, "replayed beacon: seq 5 <= 5"},
		{"zero", "0", 1, ""},
		{"leading zeros", "007", 9, "beacon state unavailable"},
		{"letters", "abc", 5, "beacon state unavailable"},
		{"negative", "-1", 5, "beacon state unavailable"},
		{"above safe", "9007199254740992", 5, "beacon state unavailable"},
	} {
		kv := NewMemoryAtomicKV()
		b := goCSignBeacon(t, kp, map[string]any{"seq": c.seq})
		_ = kv.Update(beaconSeqKey(b), func([]byte) []byte { return []byte(c.prev) })
		a, _ := NewBeaconAcceptor(kv)
		v := a.AcceptValue(b, chk)
		if c.want == "" && !v.OK || c.want != "" && (v.OK || v.Reason != c.want) {
			t.Errorf("%s: %+v", c.name, v)
		}
	}
	// the stored seq is its decimal form
	kv := NewMemoryAtomicKV()
	b := goCSignBeacon(t, kp, map[string]any{"seq": 10})
	a, _ := NewBeaconAcceptor(kv)
	if v := a.AcceptValue(b, chk); !v.OK {
		t.Fatalf("seq 10: %+v", v)
	}
	if got, _, _ := kv.Get(beaconSeqKey(b)); string(got) != "10" {
		t.Errorf("stored %q", got)
	}
}
