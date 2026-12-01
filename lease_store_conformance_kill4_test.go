package pca

import (
	"errors"
	"fmt"
	"testing"
)

// The spread check needs at least half of the shards to hold a lease: 256 leases cannot do that over 1000 shards.
func TestN5yLeaseConformanceSpreadNeedsHalfTheShards(t *testing.T) {
	_, _, err := lscRunWith(1000, true, nil)
	lscWantErr(t, err, "256 leases landed")
}

// The busiest shard may hold at most a quarter of the leases (64), not a third (85).
func TestN5yLeaseConformanceBusiestShardCap(t *testing.T) {
	found := 0
	for n := 4; n < 40 && found == 0; n++ {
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
		if hi > 64 && hi <= 85 && used >= n/2 {
			found = n
		}
	}
	if found == 0 {
		t.Fatalf("no shard count between 4 and 39 puts 65 to 85 of the 256 ids in its busiest shard")
	}
	_, _, err := lscRunWith(found, true, nil)
	lscWantErr(t, err, "256 leases landed")
}

// All 256 leases are issued, the last one included, and the lease issued after the revocation keeps its times.
func TestN5yLeaseConformanceStoredLeases(t *testing.T) {
	_, stores, err := lscRunWith(0, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	n := DefaultLeaseShards
	lscCur(t, stores[0], n, "lease-255")
	after := lscCur(t, stores[3], n, "after")
	if leaseInt(after["issued_at"]) != lscKillT0+100 || leaseInt(after["renewed_at"]) != lscKillT0+100 || leaseInt(after["expires_at"]) != lscKillT0+900_000 {
		t.Fatalf("after: %v %v %v", after["issued_at"], after["renewed_at"], after["expires_at"])
	}
}

// Rivals that fail for another reason than a fork are not counted as forks.
func TestN5yLeaseConformanceOnlyForksCountAsForks(t *testing.T) {
	_, _, err := lscRunWith(0, true, func(k *lscKV) {
		k.updFn = func(k *lscKV, key string, fn func([]byte) []byte) error {
			if !lscIsShard(key) {
				return k.inner.Update(key, fn)
			}
			down := false
			uerr := k.inner.Update(key, func(prev []byte) []byte {
				if d, ok := lscDocOf(prev); ok {
					if st, has := d.Leases["hot"]; has && leaseInt(st.Current["seq"]) == 2 {
						down = true
						return nil
					}
				}
				return fn(prev)
			})
			if uerr != nil {
				return uerr
			}
			if down {
				return errors.New("store down")
			}
			return nil
		}
	})
	lscWantErr(t, err, "atomic: the rest are forks")
}

// A failed revocation of one lease is reported by its own check.
func TestN5yLeaseConformanceRevokeByLeaseFailureIsReported(t *testing.T) {
	_, _, err := lscRunWith(0, true, func(k *lscKV) {
		k.updFn = func(k *lscKV, key string, fn func([]byte) []byte) error {
			if !lscIsShard(key) {
				return k.inner.Update(key, fn)
			}
			return lscUpd(k, key, fn, nil, func(prev, next []byte) ([]byte, error) {
				pd, _ := lscDocOf(prev)
				nd, _ := lscDocOf(next)
				if !lscHasRev(pd, "lone") && lscHasRev(nd, "lone") {
					return nil, errors.New("store down")
				}
				return next, nil
			})
		}
	})
	lscWantErr(t, err, "revoke by lease: got")
}

// A shard that lost the prefix revocation is named by the every-shard check.
func TestN5yLeaseConformancePrefixRevocationMissingInAShard(t *testing.T) {
	_, _, err := lscRunWith(0, true, func(k *lscKV) {
		k.updFn = func(k *lscKV, key string, fn func([]byte) []byte) error {
			if !lscIsShard(key) {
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

// A store that refuses the lease issued after the revocation is reported.
func TestN5yLeaseConformanceFreshLeaseAfterRevocationIsAccepted(t *testing.T) {
	_, _, err := lscRunWith(0, true, func(k *lscKV) {
		k.updFn = func(k *lscKV, key string, fn func([]byte) []byte) error {
			if !lscIsShard(key) {
				return k.inner.Update(key, fn)
			}
			return lscUpd(k, key, fn, nil, func(prev, next []byte) ([]byte, error) {
				if nd, ok := lscDocOf(next); ok {
					if _, has := nd.Leases["after"]; has {
						return nil, errors.New("store down")
					}
				}
				return next, nil
			})
		}
	})
	lscWantErr(t, err, "a lease issued after the revocation is new")
}
