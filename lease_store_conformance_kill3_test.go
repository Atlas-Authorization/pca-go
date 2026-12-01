package pca

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// faulty AtomicKV doubles that each trip exactly one check of the lease store conformance kit

const lscKillT0 int64 = 1_800_000_000_000

type lscKV struct {
	inner   *MemoryAtomicKV
	mu      sync.Mutex
	gets    map[string]int
	armed   map[string]bool
	metaUpd int
	alias   func(key string) string
	getFn   func(k *lscKV, key string, v []byte, ok bool) ([]byte, bool)
	updFn   func(k *lscKV, key string, fn func([]byte) []byte) error
}

func newLscKV() *lscKV {
	return &lscKV{inner: NewMemoryAtomicKV(), gets: map[string]int{}, armed: map[string]bool{}}
}

func (k *lscKV) Get(key string) ([]byte, bool, error) {
	if k.alias != nil {
		key = k.alias(key)
	}
	v, ok, err := k.inner.Get(key)
	if err != nil || k.getFn == nil {
		return v, ok, err
	}
	v, ok = k.getFn(k, key, v, ok)
	return v, ok, nil
}

func (k *lscKV) Update(key string, fn func([]byte) []byte) error {
	if k.alias != nil {
		key = k.alias(key)
	}
	if k.updFn == nil {
		return k.inner.Update(key, fn)
	}
	return k.updFn(k, key, fn)
}

func lscUpd(k *lscKV, key string, fn func([]byte) []byte, prevMod func([]byte) []byte, nextMod func(prev, next []byte) ([]byte, error)) error {
	var ferr error
	err := k.inner.Update(key, func(prev []byte) []byte {
		p := prev
		if prevMod != nil {
			p = prevMod(prev)
		}
		next := fn(p)
		if next == nil || nextMod == nil {
			return next
		}
		n, e := nextMod(prev, next)
		if e != nil {
			ferr = e
			return nil
		}
		return n
	})
	if err != nil {
		return err
	}
	return ferr
}

func lscIsShard(key string) bool { return strings.HasPrefix(key, "lease/") && key != leaseMetaKey }

func lscDocOf(b []byte) (leaseDocJSON, bool) {
	var d leaseDocJSON
	if b == nil || kvDecode(b, &d) != nil {
		return d, false
	}
	return d, true
}

func lscHasRev(d leaseDocJSON, value string) bool {
	for _, r := range d.Revocations {
		if r["value"] == value {
			return true
		}
	}
	return false
}

func lscDropRev(d leaseDocJSON, value string) (leaseDocJSON, bool) {
	kept := []map[string]any{}
	for _, r := range d.Revocations {
		if r["value"] != value {
			kept = append(kept, r)
		}
	}
	changed := len(kept) != len(d.Revocations)
	d.Revocations = kept
	return d, changed
}

func (k *lscKV) isArmed(key string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.armed[key]
}

// armIfNoop marks a shard once an update re-wrote a document that already held the prefix revocation (the second Revoke).
func (k *lscKV) armIfNoop(key string, prev, next []byte) {
	pd, _ := lscDocOf(prev)
	nd, _ := lscDocOf(next)
	if lscHasRev(pd, "db/prod") && lscHasRev(nd, "db/prod") {
		k.mu.Lock()
		k.armed[key] = true
		k.mu.Unlock()
	}
}

func lscRunWith(shards int, withReopen bool, cfg func(k *lscKV)) ([]string, []*lscKV, error) {
	var stores []*lscKV
	kit := LeaseStoreKit{Shards: shards, Open: func() (AtomicKV, error) {
		k := newLscKV()
		if cfg != nil {
			cfg(k)
		}
		stores = append(stores, k)
		return k, nil
	}}
	if withReopen {
		kit.Reopen = func(kv AtomicKV) (AtomicKV, error) { return kv, nil }
	}
	passed, err := RunLeaseStoreConformance(kit)
	return passed, stores, err
}

func lscWantErr(t *testing.T, err error, part string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), part) {
		t.Fatalf("want an error containing %q, got %v", part, err)
	}
}

func lscCur(t *testing.T, k *lscKV, shards int, id string) map[string]any {
	t.Helper()
	b, _, _ := k.inner.Get(leaseShardKey(shards, leaseShardOf(id, shards)))
	d, ok := lscDocOf(b)
	if !ok {
		t.Fatalf("no stored shard for %s", id)
	}
	st, has := d.Leases[id]
	if !has {
		t.Fatalf("lease %s is not stored", id)
	}
	return st.Current
}

func lscRevAt(t *testing.T, k *lscKV, shards, shard int, value string) map[string]any {
	t.Helper()
	b, _, _ := k.inner.Get(leaseShardKey(shards, shard))
	d, _ := lscDocOf(b)
	for _, r := range d.Revocations {
		if r["value"] == value {
			return r
		}
	}
	t.Fatalf("shard %d holds no revocation of %s", shard, value)
	return nil
}

func TestLeaseStoreConformanceKill3StoredValues(t *testing.T) {
	passed, stores, err := lscRunWith(0, true, nil)
	if err != nil || len(passed) != 7 || len(stores) != 7 {
		t.Fatalf("plain run: %v %v %d", err, passed, len(stores))
	}
	n := DefaultLeaseShards
	for id, path := range map[string]string{"lease-0": "svc/1/lease-0", "lease-10": "svc/2/lease-10", "lease-100": "svc/0/lease-100"} {
		cur := lscCur(t, stores[0], n, id)
		if cur["path"] != path {
			t.Fatalf("%s path %v, want %s", id, cur["path"], path)
		}
		if leaseInt(cur["expires_at"]) != lscKillT0+600_000 {
			t.Fatalf("%s expires_at %v", id, cur["expires_at"])
		}
	}
	hot := lscCur(t, stores[1], n, "hot")
	dig := leaseStr(hot, "justification_digest")
	i, aerr := strconv.Atoi(strings.TrimPrefix(dig, "r"))
	if aerr != nil || leaseInt(hot["expires_at"]) != lscKillT0+700_000+int64(i) {
		t.Fatalf("hot winner %s expires_at %v", dig, hot["expires_at"])
	}
	ind := lscCur(t, stores[2], n, "ind-0")
	if leaseInt(ind["renewed_at"]) != lscKillT0+10 || leaseInt(ind["expires_at"]) != lscKillT0+900_000 {
		t.Fatalf("ind-0 renewal %v %v", ind["renewed_at"], ind["expires_at"])
	}
	lone := lscRevAt(t, stores[3], n, leaseShardOf("lone", n), "lone")
	if leaseInt(lone["revoked_at"]) != lscKillT0+5 {
		t.Fatalf("lone revoked_at %v", lone["revoked_at"])
	}
	pre := lscRevAt(t, stores[3], n, 0, "db/prod")
	if leaseInt(pre["revoked_at"]) != lscKillT0+10 {
		t.Fatalf("prefix revoked_at %v", pre["revoked_at"])
	}
	per := lscCur(t, stores[5], n, "persist")
	if leaseInt(per["expires_at"]) != lscKillT0+800_000 {
		t.Fatalf("persist expires_at %v", per["expires_at"])
	}
	gone := lscRevAt(t, stores[5], n, 0, "gone")
	if leaseInt(gone["revoked_at"]) != lscKillT0+50 {
		t.Fatalf("gone revoked_at %v", gone["revoked_at"])
	}
	small := lscCur(t, stores[6], n, "small")
	if leaseInt(small["max_ttl"]) != 86_400_000 {
		t.Fatalf("small max_ttl %v", small["max_ttl"])
	}
	trig := lscCur(t, stores[6], n, "trigger")
	if leaseInt(trig["issued_at"]) != lscKillT0+86_400_001 || leaseInt(trig["max_ttl"]) != 5000 {
		t.Fatalf("trigger %v %v", trig["issued_at"], trig["max_ttl"])
	}
}

func TestLeaseStoreConformanceKill3NoReopenSkipsTheRestartCheck(t *testing.T) {
	passed, _, err := lscRunWith(0, false, nil)
	if err != nil || len(passed) != 6 {
		t.Fatalf("a kit without Reopen must pass the other six checks: %v %v", err, passed)
	}
	for _, p := range passed {
		if p == "state survives a restart" {
			t.Fatalf("the restart check ran without Reopen")
		}
	}
}

// 357 shards: exactly half (178) hold a lease, which still passes; 11 shards: the id "lone" lives in shard 0
func TestLeaseStoreConformanceKill3ShardCountsAtTheBoundary(t *testing.T) {
	for _, n := range []int{357, 11} {
		passed, _, err := lscRunWith(n, true, nil)
		if err != nil || len(passed) != 7 {
			t.Fatalf("shards %d: %v %v", n, err, passed)
		}
	}
}

func TestLeaseStoreConformanceKill3SpreadCatchesAGetThatReturnsTheWrongLease(t *testing.T) {
	_, _, err := lscRunWith(0, true, func(k *lscKV) {
		k.getFn = func(k *lscKV, key string, v []byte, ok bool) ([]byte, bool) {
			d, good := lscDocOf(v)
			if !ok || !good || !lscIsShard(key) {
				return v, ok
			}
			for id, st := range d.Leases {
				st.Current["lease_id"] = "x"
				d.Leases[id] = st
			}
			return kvEncode(d), true
		}
	})
	lscWantErr(t, err, "not found after issue")
}

func lscArmUpd(k *lscKV, key string, fn func([]byte) []byte) error {
	if !lscIsShard(key) {
		return k.inner.Update(key, fn)
	}
	return lscUpd(k, key, fn, nil, func(prev, next []byte) ([]byte, error) {
		k.armIfNoop(key, prev, next)
		return next, nil
	})
}

func TestLeaseStoreConformanceKill3PrefixRevokeFailureIsReported(t *testing.T) {
	_, _, err := lscRunWith(0, true, func(k *lscKV) {
		k.updFn = func(k *lscKV, key string, fn func([]byte) []byte) error {
			if !lscIsShard(key) {
				return k.inner.Update(key, fn)
			}
			return lscUpd(k, key, fn, nil, func(prev, next []byte) ([]byte, error) {
				pd, _ := lscDocOf(prev)
				nd, _ := lscDocOf(next)
				if !lscHasRev(pd, "db/prod") && lscHasRev(nd, "db/prod") {
					return nil, errors.New("store down")
				}
				return next, nil
			})
		}
	})
	lscWantErr(t, err, "revoke by prefix covers every lease in every shard")
}

func TestLeaseStoreConformanceKill3RepeatedRevokeFailureIsReported(t *testing.T) {
	_, _, err := lscRunWith(0, true, func(k *lscKV) {
		k.updFn = func(k *lscKV, key string, fn func([]byte) []byte) error {
			if !lscIsShard(key) {
				return k.inner.Update(key, fn)
			}
			return lscUpd(k, key, fn, nil, func(prev, next []byte) ([]byte, error) {
				pd, _ := lscDocOf(prev)
				nd, _ := lscDocOf(next)
				if lscHasRev(pd, "db/prod") && lscHasRev(nd, "db/prod") {
					return nil, errors.New("store down")
				}
				return next, nil
			})
		}
	})
	lscWantErr(t, err, "revoke twice is idempotent")
}

func TestLeaseStoreConformanceKill3DuplicateRevocationIsReported(t *testing.T) {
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
				nd.Revocations = append(append([]map[string]any{}, nd.Revocations...), nd.Revocations...)
				return kvEncode(nd), nil
			})
		}
	})
	lscWantErr(t, err, "no duplicate in shard")
}

// a store that forgets the prefix revocation when a lease is read: the revoked lease would be allowed. The stored renewed_at is
// moved to T0+11 so that a check at T0+10 would deny for another reason (not yet valid) and hide the missing revocation.
func TestLeaseStoreConformanceKill3RevokedLeaseMustBeDenied(t *testing.T) {
	_, _, err := lscRunWith(0, true, func(k *lscKV) {
		k.updFn = lscArmUpd
		k.getFn = func(k *lscKV, key string, v []byte, ok bool) ([]byte, bool) {
			d, good := lscDocOf(v)
			if !ok || !good || !lscIsShard(key) || !k.isArmed(key) {
				return v, ok
			}
			k.mu.Lock()
			n := k.gets[key]
			k.gets[key] = n + 1
			k.mu.Unlock()
			if n < 2 || n%2 == 1 {
				return v, ok
			}
			d, _ = lscDropRev(d, "db/prod")
			for id, st := range d.Leases {
				st.Current["renewed_at"] = jsNumber(float64(lscKillT0 + 11))
				d.Leases[id] = st
			}
			return kvEncode(d), true
		}
	})
	lscWantErr(t, err, "check rv-")
}

// a store whose update forgets the prefix revocation: the renewal of a revoked lease would be accepted (and is then stored)
func TestLeaseStoreConformanceKill3RenewalOfARevokedLeaseIsRefused(t *testing.T) {
	var kept *lscKV
	opened := 0
	_, _, err := lscRunWith(0, true, func(k *lscKV) {
		opened++
		if opened == 4 {
			kept = k // the revocation placement store
		}
		k.updFn = func(k *lscKV, key string, fn func([]byte) []byte) error {
			if !lscIsShard(key) {
				return k.inner.Update(key, fn)
			}
			return lscUpd(k, key, fn, func(prev []byte) []byte {
				if k.isArmed(key) {
					if d, ok := lscDocOf(prev); ok {
						d, _ = lscDropRev(d, "db/prod")
						return kvEncode(d)
					}
				}
				return prev
			}, func(prev, next []byte) ([]byte, error) {
				k.armIfNoop(key, prev, next)
				return next, nil
			})
		}
	})
	lscWantErr(t, err, "renewal of rv-0 refused")
	cur := lscCur(t, kept, DefaultLeaseShards, "rv-0")
	if leaseInt(cur["renewed_at"]) != lscKillT0+20 || leaseInt(cur["expires_at"]) != lscKillT0+700_000 {
		t.Fatalf("stored renewal %v %v", cur["renewed_at"], cur["expires_at"])
	}
}

// a store that lets another shard count read the pinned one: the kit must see the check allow and report it
func TestLeaseStoreConformanceKill3ShardMismatchMustDenyTheCheck(t *testing.T) {
	_, _, err := lscRunWith(0, true, func(k *lscKV) {
		k.alias = func(key string) string {
			if strings.HasPrefix(key, fmt.Sprintf("lease/%d/", DefaultLeaseShards*2)) {
				return leaseShardKey(DefaultLeaseShards, leaseShardOf("m1", DefaultLeaseShards))
			}
			return key
		}
		k.updFn = func(k *lscKV, key string, fn func([]byte) []byte) error {
			if key == leaseMetaKey {
				k.mu.Lock()
				k.metaUpd++
				n := k.metaUpd
				k.mu.Unlock()
				if n >= 3 {
					return lscUpd(k, key, fn, func([]byte) []byte { return nil }, nil)
				}
			}
			return k.inner.Update(key, fn)
		}
	})
	lscWantErr(t, err, "shard mismatch check")
}

func TestLeaseStoreConformanceKill3ExpiredRevocationMustBePruned(t *testing.T) {
	_, _, err := lscRunWith(0, true, func(k *lscKV) {
		k.updFn = func(k *lscKV, key string, fn func([]byte) []byte) error {
			if !lscIsShard(key) {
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

func TestLeaseStoreConformanceKill3FreshRevocationMustSurvivePruning(t *testing.T) {
	_, _, err := lscRunWith(0, true, func(k *lscKV) {
		k.updFn = func(k *lscKV, key string, fn func([]byte) []byte) error {
			if !lscIsShard(key) {
				return k.inner.Update(key, fn)
			}
			return lscUpd(k, key, fn, nil, func(prev, next []byte) ([]byte, error) {
				nd, ok := lscDocOf(next)
				if !ok {
					return next, nil
				}
				nd, changed := lscDropRev(nd, "zzz")
				if !changed {
					return next, nil
				}
				return kvEncode(nd), nil
			})
		}
	})
	lscWantErr(t, err, "lost the fresh revocation")
}
