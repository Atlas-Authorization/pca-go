package pca

import (
	"testing"
	"time"
)

// A value that cannot be encoded is refused, never written as an empty record.
func TestCibaKvCasRefusesUnencodableValue(t *testing.T) {
	s, _ := NewKvApprovalStore(cibaKillKv{})
	if ok, err := s.Cas("k", 0, func() {}); ok || err == nil {
		t.Fatalf("got %v %v", ok, err)
	}
}

func TestCibaDirKvZeroTimeoutIsFiveSeconds(t *testing.T) {
	kv, err := NewDirectoryKv(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := kv.(*dirKv).timeout; got != 5*time.Second {
		t.Fatalf("timeout %v", got)
	}
}
