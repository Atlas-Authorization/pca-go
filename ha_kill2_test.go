package pca

import "testing"

// A supplied clock is the store's clock.
func TestN4xKvLeaseStoreUsesTheGivenClock(t *testing.T) {
	st := NewKvLeaseStore(CreateMemoryDurableKv(), "k", func() float64 { return 42 })
	if now, err := st.Now(); err != nil || now != 42 {
		t.Fatalf("got %v %v", now, err)
	}
}
