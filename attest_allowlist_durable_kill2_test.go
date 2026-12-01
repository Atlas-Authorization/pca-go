package pca

import "testing"

// a store that reports a record while saying nothing was stored
type n7xNoOkKv struct{ DurableStateKv }

func (k n7xNoOkKv) Update(key string, fn func(prev any, ok bool) (any, bool)) (any, bool, error) {
	v, _, err := k.DurableStateKv.Update(key, fn)
	return v, false, err
}

func TestN7xAllowlistDurableIgnoresCallerLastSeen(t *testing.T) {
	man, opts := alDurKillManifest(t, "op", 3)
	hi, dg := int64(10), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	opts.LastSeenVersion, opts.LastSeenDigest = &hi, &dg
	if r := VerifyAllowlistDurable(man, opts, CreateMemoryDurableKv()); !r.OK {
		t.Fatalf("a LastSeen in the options is ignored: %+v", r)
	}
}

func TestN7xAllowlistDurableStoreSayingNothingStoredIsRollback(t *testing.T) {
	man, opts := alDurKillManifest(t, "op", 3)
	r := VerifyAllowlistDurable(man, opts, n7xNoOkKv{CreateMemoryDurableKv()})
	if r.OK || r.Code != "rollback" {
		t.Fatalf("no stored record is not an acceptance: %+v", r)
	}
}
