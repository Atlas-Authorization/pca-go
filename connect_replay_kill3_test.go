package pca

import (
	"strings"
	"testing"
)

func TestM6xGuardAudienceLengthBoundary(t *testing.T) {
	p := lane8Pcactn()
	aud := strings.Repeat("a", 256)
	p["aud"] = aud
	if v := GuardPcactnReplay(NewInMemoryPcactnReplayStore(10), p, aud, 1500, nil, false, nil); !v.OK {
		t.Errorf("an audience of 256 bytes: %+v", v)
	}
	aud = strings.Repeat("a", 257)
	p["aud"] = aud
	if v := GuardPcactnReplay(NewInMemoryPcactnReplayStore(10), p, aud, 1500, nil, false, nil); v.OK {
		t.Errorf("an audience of 257 bytes must be refused: %+v", v)
	}
}

func TestM6xConsumeOnceEntryLiveUntilItsHorizonInclusive(t *testing.T) {
	s := NewInMemoryPcactnReplayStore(5)
	if ok, err := s.ConsumeOnce("k", 10, 0); !ok || err != nil {
		t.Fatalf("first consume: %v %v", ok, err)
	}
	if ok, err := s.ConsumeOnce("k", 20, 10); ok || err != nil {
		t.Fatalf("an entry whose horizon equals now is still live: %v %v", ok, err)
	}
}
