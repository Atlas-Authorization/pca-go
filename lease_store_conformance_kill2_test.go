package pca

import (
	"errors"
	"strings"
	"testing"
)

func TestLeaseStoreConformanceKill2OpenFailureIsReturned(t *testing.T) {
	boom := errors.New("open failed")
	_, err := RunLeaseStoreConformance(LeaseStoreKit{Open: func() (AtomicKV, error) { return nil, boom }})
	if !errors.Is(err, boom) {
		t.Fatalf("a failing store must surface as an error, not a panic: %v", err)
	}
}

func TestLeaseStoreConformanceKill2OneShardIsNotASpread(t *testing.T) {
	_, err := RunLeaseStoreConformance(LeaseStoreKit{Open: func() (AtomicKV, error) { return MemoryLeaseKv(), nil }, Shards: 1})
	if err == nil || !strings.Contains(err.Error(), "256 leases landed") {
		t.Fatalf("all leases in one shard must fail the spread check: %v", err)
	}
}
