package pca

import "testing"

// A stored seq is read and re-rendered in decimal: "10" is a clean prior value, while a digit outside base ten is junk.
func TestBeaconAcceptValueDecimalBase(t *testing.T) {
	kp, _ := NewKeyPair()
	chk := bvkCheck(kp)
	for _, c := range []struct {
		prev string
		seq  int
		want string
	}{
		{"10", 11, ""},
		{"9", 10, ""},
		{"a", 11, "beacon state unavailable"},
	} {
		kv := NewMemoryAtomicKV()
		b := goCSignBeacon(t, kp, map[string]any{"seq": c.seq})
		_ = kv.Update(beaconSeqKey(b), func([]byte) []byte { return []byte(c.prev) })
		a, _ := NewBeaconAcceptor(kv)
		v := a.AcceptValue(b, chk)
		if c.want == "" && !v.OK || c.want != "" && (v.OK || v.Reason != c.want) {
			t.Errorf("prev %q: %+v", c.prev, v)
		}
	}
}
