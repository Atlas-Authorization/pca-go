package pca

import "testing"

// grants_lease.go ShardRevocations: shards are numbered 0 to shards-1.
func TestN1xLeaseShardRevocationsBounds(t *testing.T) {
	reg := NewLeaseRegistryShards(LeasePolicy{}, NewMemoryAtomicKV(), 4)
	for _, i := range []int{-1, 4, 5} {
		if r, err := reg.ShardRevocations(i); err == nil || r != nil || err.Error() != "shardRevocations: no such shard" {
			t.Errorf("shard %d: %v %v", i, r, err)
		}
	}
	for _, i := range []int{0, 3} {
		if r, err := reg.ShardRevocations(i); err != nil || r == nil {
			t.Errorf("shard %d: %v %v", i, r, err)
		}
	}
}

// grants_lease.go LeaseResourceHandler: a revoke the store cannot decide is 503; an unknown authority is 403.
func TestN1xLeaseRevokeStatuses(t *testing.T) {
	kp := grantsKP("glk-auth")
	other := grantsKP("glk-other")
	revoke := func(reg *LeaseRegistry, signer *KeyPair) GrantsHTTPResponse {
		rev, err := SignLeaseRevocation(signer, map[string]any{"target": "lease", "value": "L1", "revoked_at": jnum(500)})
		if err != nil {
			t.Fatal(err)
		}
		h := LeaseResourceHandler(reg, LeaseHTTPOptions{Authenticate: grantsAuthWho})
		return glkPost(h, "/pca/leases/revoke", map[string]any{"revocation": rev})
	}
	pol := LeasePolicy{Authorities: []string{kp.Public}}
	want := func(name string, r GrantsHTTPResponse, status int, code string) {
		t.Helper()
		if b, _ := r.Body.(map[string]any); r.Status != status || b["error"] != code {
			t.Errorf("%s: %d %v", name, r.Status, r.Body)
		}
	}
	want("store down", revoke(NewLeaseRegistry(pol, brokenKv{}), kp), 503, "store_unreachable")
	want("unknown authority", revoke(NewLeaseRegistry(pol, NewMemoryAtomicKV()), other), 403, "unknown_authority")
	if r := revoke(NewLeaseRegistry(pol, NewMemoryAtomicKV()), kp); r.Status != 200 {
		t.Errorf("accepted: %d %v", r.Status, r.Body)
	}
}
