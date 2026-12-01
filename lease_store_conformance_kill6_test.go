package pca

import (
	"errors"
	"fmt"
	"testing"
)

func TestP5xLeaseConfStoredMaxTtlAndTriggerExpiry(t *testing.T) {
	_, stores, err := lscRunWith(0, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	n := DefaultLeaseShards
	if cur := lscCur(t, stores[0], n, "lease-0"); leaseInt(cur["max_ttl"]) != 3_600_000 {
		t.Fatalf("lease-0 max_ttl %v", cur["max_ttl"])
	}
	trig := lscCur(t, stores[6], n, "trigger")
	if leaseInt(trig["expires_at"]) != lscKillT0+86_400_001+1000 {
		t.Fatalf("trigger expires_at %v", trig["expires_at"])
	}
}

func TestP5xLeaseConfNonErrorPanicIsReported(t *testing.T) {
	_, err := RunLeaseStoreConformance(LeaseStoreKit{Open: func() (AtomicKV, error) { panic("kaboom") }})
	if err == nil || err.Error() != "lease store conformance: kaboom" {
		t.Fatalf("got %v", err)
	}
}

func TestP5xLeaseConfReopenFailureIsReported(t *testing.T) {
	_, err := RunLeaseStoreConformance(LeaseStoreKit{
		Open:   func() (AtomicKV, error) { return MemoryLeaseKv(), nil },
		Reopen: func(AtomicKV) (AtomicKV, error) { return nil, errors.New("nope") },
	})
	lscWantErr(t, err, "restart: reopen failed: nope")
}

func TestP5xLeaseConfFailedIssueIsReportedAtTheIssue(t *testing.T) {
	_, _, err := lscRunWith(0, true, func(k *lscKV) {
		k.updFn = func(k *lscKV, key string, fn func([]byte) []byte) error {
			if lscIsShard(key) {
				return errors.New("down")
			}
			return k.inner.Update(key, fn)
		}
	})
	lscWantErr(t, err, "spread: issue lease-0")
}

func TestP5xLeaseConfSpreadAtTheBusiestShardBoundaries(t *testing.T) {
	under, over := 0, 0
	for n := 4; n <= MaxLeaseShards && (under == 0 || over == 0); n++ {
		per := make([]int, n)
		for i := 0; i < 256; i++ {
			per[leaseShardOf(fmt.Sprintf("lease-%d", i), n)]++
		}
		hi, used := 0, 0
		for _, c := range per {
			hi = max(hi, c)
			if c > 0 {
				used++
			}
		}
		if under == 0 && hi >= 52 && hi <= 64 && used >= n/2 {
			under = n
		}
		if over == 0 && hi > 64 && per[n-1] <= 64 && used >= n/2 {
			over = n
		}
	}
	if under == 0 || over == 0 {
		t.Fatalf("no shard counts found: %d %d", under, over)
	}
	if _, _, err := lscRunWith(under, true, nil); err != nil {
		t.Fatalf("a busiest shard of up to 64 leases passes the spread: %v", err)
	}
	_, _, err := lscRunWith(over, true, nil)
	lscWantErr(t, err, "256 leases landed")
}

func TestP5xLeaseConfOneFailedRenewalFailsIndependence(t *testing.T) {
	_, _, err := lscRunWith(0, true, func(k *lscKV) {
		k.updFn = func(k *lscKV, key string, fn func([]byte) []byte) error {
			if !lscIsShard(key) {
				return k.inner.Update(key, fn)
			}
			return lscUpd(k, key, fn, nil, func(prev, next []byte) ([]byte, error) {
				if nd, ok := lscDocOf(next); ok {
					if st, has := nd.Leases["ind-7"]; has && leaseInt(st.Current["seq"]) == 2 {
						return nil, errors.New("store down")
					}
				}
				return next, nil
			})
		}
	})
	lscWantErr(t, err, "independence")
}

func TestP5xLeaseConfPrefixRevocationMissingOnlyInShardZero(t *testing.T) {
	zero := leaseShardKey(DefaultLeaseShards, 0)
	_, _, err := lscRunWith(0, true, func(k *lscKV) {
		k.updFn = func(k *lscKV, key string, fn func([]byte) []byte) error {
			if key != zero {
				return k.inner.Update(key, fn)
			}
			return lscUpd(k, key, fn, nil, func(prev, next []byte) ([]byte, error) {
				pd, _ := lscDocOf(prev)
				nd, ok := lscDocOf(next)
				if !ok || !lscHasRev(pd, "db/prod") || !lscHasRev(nd, "db/prod") {
					return next, nil
				}
				nd, _ = lscDropRev(nd, "db/prod")
				return kvEncode(nd), nil
			})
		}
	})
	lscWantErr(t, err, "prefix revocation in every shard")
}

func TestP5xLeaseConfRevocationLostEarlyInShardZero(t *testing.T) {
	zero := leaseShardKey(DefaultLeaseShards, 0)
	_, _, err := lscRunWith(0, true, func(k *lscKV) {
		k.updFn = func(k *lscKV, key string, fn func([]byte) []byte) error {
			if key != zero {
				return k.inner.Update(key, fn)
			}
			return lscUpd(k, key, fn, nil, func(prev, next []byte) ([]byte, error) {
				nd, ok := lscDocOf(next)
				if !ok {
					return next, nil
				}
				nd, changed := lscDropRev(nd, "svc")
				if !changed {
					return next, nil
				}
				return kvEncode(nd), nil
			})
		}
	})
	lscWantErr(t, err, "kept before the ceiling passes (shard 0)")
}

func TestP5xLeaseConfExpiredRevocationKeptOnlyInShardZero(t *testing.T) {
	zero := leaseShardKey(DefaultLeaseShards, 0)
	_, _, err := lscRunWith(0, true, func(k *lscKV) {
		k.updFn = func(k *lscKV, key string, fn func([]byte) []byte) error {
			if key != zero {
				return k.inner.Update(key, fn)
			}
			return lscUpd(k, key, fn, nil, func(prev, next []byte) ([]byte, error) {
				pd, _ := lscDocOf(prev)
				nd, ok := lscDocOf(next)
				if !ok || lscHasRev(nd, "svc") {
					return next, nil
				}
				changed := false
				for _, r := range pd.Revocations {
					if r["value"] == "svc" {
						nd.Revocations = append(nd.Revocations, r)
						changed = true
					}
				}
				if !changed {
					return next, nil
				}
				return kvEncode(nd), nil
			})
		}
	})
	lscWantErr(t, err, "still holds the expired revocation")
}
