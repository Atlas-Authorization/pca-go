package pca

import (
	"errors"
	"testing"
)

func TestM4xShardRevocationsRefusesAnotherShardCount(t *testing.T) {
	kv := NewMemoryAtomicKV()
	pinned := NewLeaseRegistryShards(LeasePolicy{}, kv, 4)
	if _, err := pinned.ShardRevocations(0); err != nil {
		t.Fatalf("the first use pins the count: %v", err)
	}
	other := NewLeaseRegistryShards(LeasePolicy{}, kv, 2)
	if r, err := other.ShardRevocations(0); err == nil || r != nil || err.Error() != "pca: the lease store was opened with another shard count" {
		t.Fatalf("%v %v", r, err)
	}
}

func TestM4xRenewLeaseAtOrPastTheCapIsExpired(t *testing.T) {
	kp := grantsKP("glk-auth")
	reg := NewLeaseRegistry(LeasePolicy{Authorities: []string{kp.Public}}, NewMemoryAtomicKV())
	if r := reg.Accept(glkRec(t, kp, nil), nil); !r.Ok {
		t.Fatal(r)
	}
	// the cap is issued_at 100 + max_ttl 1000: renewing exactly at it, or after it, can extend nothing
	for _, now := range []int64{1100, 1101} {
		r := RenewLease(kp, reg, "L1", LeaseRenewOptions{Now: jnum(now), Increment: jnum(100), JustificationDigest: "J2"})
		if r["ok"] != false || r["code"] != "expired_lease" {
			t.Errorf("now %d: %v", now, r)
		}
	}
}

func TestM4xLeasePostOnABrokenStoreIs503(t *testing.T) {
	kp := grantsKP("glk-auth")
	reg := NewLeaseRegistry(LeasePolicy{Authorities: []string{kp.Public}}, brokenKv{})
	h := LeaseResourceHandler(reg, LeaseHTTPOptions{Authenticate: grantsAuthWho})
	r := glkPost(h, "/pca/leases", map[string]any{"lease": glkRec(t, kp, nil)})
	if b, _ := r.Body.(map[string]any); r.Status != 503 || b["error"] != "store_unreachable" {
		t.Fatalf("%d %v", r.Status, r.Body)
	}
}

type m4xNamedErr struct{}

func (m4xNamedErr) Error() string { return "boom" }
func (m4xNamedErr) Name() string  { return "TypeError" }

func TestM4xGrantsErrNameFallsBackToError(t *testing.T) {
	if got := grantsErrName(errors.New("plain")); got != "Error" {
		t.Fatalf("%q", got)
	}
	if got := grantsErrName(m4xNamedErr{}); got != "TypeError" {
		t.Fatalf("%q", got)
	}
}
