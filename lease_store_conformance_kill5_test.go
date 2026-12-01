package pca

import (
	"fmt"
	"testing"
)

// k9xLscSpread returns the busiest shard and the number of used shards when 256 lease ids are spread over n shards.
func k9xLscSpread(n int) (int, int) {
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
	return hi, used
}

// One used shard short of half is a failed spread (the used counter starts at zero).
func TestK9xLeaseConformanceOneShardShortOfHalfFails(t *testing.T) {
	found := 0
	for n := 4; n <= MaxLeaseShards && found == 0; n++ {
		if hi, used := k9xLscSpread(n); hi <= 64 && used == n/2-1 {
			found = n
		}
	}
	if found == 0 {
		t.Fatalf("no shard count puts exactly half minus one shards in use")
	}
	_, _, err := lscRunWith(found, true, nil)
	lscWantErr(t, err, "256 leases landed")
}

// Less than half of the shards used fails even when it is more than a third.
func TestK9xLeaseConformanceBetweenThirdAndHalfFails(t *testing.T) {
	found := 0
	for n := 6; n <= MaxLeaseShards && found == 0; n++ {
		if hi, used := k9xLscSpread(n); hi <= 64 && used >= n/3 && used < n/2 {
			found = n
		}
	}
	if found == 0 {
		t.Fatalf("no shard count uses between a third and half of the shards")
	}
	_, _, err := lscRunWith(found, true, nil)
	lscWantErr(t, err, "256 leases landed")
}

// The signing key is the one derived from 32 bytes of 61, and the renewal of the restart lease is stored at T0+5.
func TestK9xLeaseConformanceSignerAndRenewalTime(t *testing.T) {
	_, stores, err := lscRunWith(0, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = 61
	}
	kp, kerr := KeyPairFromSeed(seed)
	if kerr != nil {
		t.Fatal(kerr)
	}
	n := DefaultLeaseShards
	if got := lscCur(t, stores[0], n, "lease-0")["authority"]; got != kp.Public {
		t.Fatalf("authority %v, want %v", got, kp.Public)
	}
	per := lscCur(t, stores[5], n, "persist")
	if leaseInt(per["renewed_at"]) != lscKillT0+5 {
		t.Fatalf("persist renewed_at %v", per["renewed_at"])
	}
}

// A store that forgets the pinned shard count lets another count in: reported by the accept check.
func TestK9xLeaseConformanceShardMismatchMustRefuseTheAccept(t *testing.T) {
	_, _, err := lscRunWith(0, true, func(k *lscKV) {
		k.updFn = func(k *lscKV, key string, fn func([]byte) []byte) error {
			if key == leaseMetaKey {
				k.mu.Lock()
				k.metaUpd++
				n := k.metaUpd
				k.mu.Unlock()
				if n >= 2 {
					return lscUpd(k, key, fn, func([]byte) []byte { return nil }, nil)
				}
			}
			return k.inner.Update(key, fn)
		}
	})
	lscWantErr(t, err, "shard mismatch accept")
}

// A store that loses the restart revocation of shard 0 is reported (the check reads shard 0, not another).
func TestK9xLeaseConformanceRestartRevocationLostInShardZero(t *testing.T) {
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
				nd, changed := lscDropRev(nd, "gone")
				if !changed {
					return next, nil
				}
				return kvEncode(nd), nil
			})
		}
	})
	lscWantErr(t, err, "restart: revocation kept")
}
