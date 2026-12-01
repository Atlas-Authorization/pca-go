package pca

import "testing"

// A stored seq equal to the largest safe integer is a clean prior value: the beacon at that seq is a replay, not junk state.
func TestP4xBeaconAcceptValueAtTheSafeMaximumIsAReplay(t *testing.T) {
	kp, _ := NewKeyPair()
	chk := bvkCheck(kp)
	kv := NewMemoryAtomicKV()
	b := goCSignBeacon(t, kp, map[string]any{"seq": int(maxSafeBeaconInt)})
	_ = kv.Update(beaconSeqKey(b), func([]byte) []byte { return []byte("9007199254740991") })
	a, _ := NewBeaconAcceptor(kv)
	v := a.AcceptValue(b, chk)
	if v.OK || v.Reason != "replayed beacon: seq 9007199254740991 <= 9007199254740991" {
		t.Fatalf("%+v", v)
	}
}

// An optimistic store may call the update function again: each call decides from scratch (a replay or junk read on an earlier
// call does not leak into the later one).
func TestP4xBeaconAcceptValueRetryDecidesFromScratch(t *testing.T) {
	kp, _ := NewKeyPair()
	chk := bvkCheck(kp)
	for _, first := range []string{"9", "abc"} {
		kv := goCBeaconKV{func(_ string, fn func([]byte) []byte) error {
			fn([]byte(first))
			fn(nil)
			return nil
		}}
		a, _ := NewBeaconAcceptor(kv)
		if v := a.AcceptValue(goCSignBeacon(t, kp, map[string]any{"seq": 3}), chk); !v.OK {
			t.Errorf("first call saw %q: %+v", first, v)
		}
	}
}

// A string issuer list is a substring test on the coerced issuer: an absent issuer coerces to "undefined".
func TestP4xBeaconVerifyAbsentIssuerCoercesToUndefined(t *testing.T) {
	b := map[string]any{"v": jsNumber(2), "instance": "inst"}
	v := VerifyLivenessBeaconValue(b, map[string]any{"issuers": "undefined", "instance": "inst"})
	if v.OK || v.Reason != "malformed beacon" {
		t.Fatalf("%+v", v)
	}
	v = VerifyLivenessBeaconValue(b, map[string]any{"issuers": "nothing", "instance": "inst"})
	if v.OK || v.Reason != "issuer not pinned" {
		t.Fatalf("%+v", v)
	}
}
