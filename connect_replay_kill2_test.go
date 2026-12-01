package pca

import (
	"strings"
	"testing"
)

// The largest safe integer is itself a safe integer; the next one is not.
func TestN4xReplaySafeIntUpperBound(t *testing.T) {
	if !replaySafeInt(9007199254740991) {
		t.Fatal("2^53-1 is a safe integer")
	}
	if replaySafeInt(9007199254740992) {
		t.Fatal("2^53 is not")
	}
	if f, ok := replaySafeNonNeg(9007199254740991.0); !ok || f != 9007199254740991 {
		t.Fatalf("got %v %v", f, ok)
	}
}

// The component bound is 512 UTF-8 bytes (the literal, not the constant's own value).
func TestN4xReplayComponentBoundIs512(t *testing.T) {
	st := NewInMemoryPcactnReplayStore(10)
	p := lane8Pcactn()
	p["grant_ref"] = strings.Repeat("g", 512)
	if v := GuardPcactnReplay(st, p, "aud", 1500, nil, false, nil); !v.OK {
		t.Fatalf("512 bytes: %+v", v)
	}
	p["grant_ref"] = strings.Repeat("h", 513)
	if v := GuardPcactnReplay(st, p, "aud", 1500, nil, false, nil); v.OK || v.Code != "malformed" {
		t.Fatalf("513 bytes: %+v", v)
	}
	if ConnectReplayMaxComponentLen != 512 {
		t.Fatalf("bound %d", ConnectReplayMaxComponentLen)
	}
}
