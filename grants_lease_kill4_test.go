package pca

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
)

// p4xLeaseKV is a memory store whose shard reads can be made to fail after an allowance; the meta key always works.
type p4xLeaseKV struct {
	inner      AtomicKV
	armed      bool
	allow, got int
}

func (k *p4xLeaseKV) Get(key string) ([]byte, bool, error) {
	if k.armed && key != leaseMetaKey {
		k.got++
		if k.got > k.allow {
			return nil, false, errors.New("down")
		}
	}
	return k.inner.Get(key)
}

func (k *p4xLeaseKV) Update(key string, fn func([]byte) []byte) error { return k.inner.Update(key, fn) }

func p4xLeaseSetup(t *testing.T) (*LeaseRegistry, *p4xLeaseKV, *KeyPair) {
	t.Helper()
	kp := grantsKP("p4x-auth")
	kv := &p4xLeaseKV{inner: NewMemoryAtomicKV()}
	reg := NewLeaseRegistry(LeasePolicy{Authorities: []string{kp.Public}}, kv)
	if r := reg.Accept(glkRec(t, kp, nil), nil); !r.Ok {
		t.Fatalf("precondition: %+v", r)
	}
	return reg, kv, kp
}

func TestP4xLeaseReadsReturnStoreFailures(t *testing.T) {
	reg, kv, _ := p4xLeaseSetup(t)
	if h, err := reg.History("L1"); err != nil || h == nil {
		t.Fatalf("precondition: the ledger reads: %v %v", h, err)
	}
	if r, err := reg.ShardRevocations(0); err != nil || r == nil {
		t.Fatalf("precondition: the shard reads: %v %v", r, err)
	}
	kv.armed = true
	if h, err := reg.History("L1"); err == nil || h != nil {
		t.Errorf("History over a failing shard read: %v %v", h, err)
	}
	kv.got = 0
	if r, err := reg.ShardRevocations(0); err == nil || r != nil {
		t.Errorf("ShardRevocations over a failing shard read: %v %v", r, err)
	}
	// a store that cannot even pin the shard count
	down := NewLeaseRegistry(LeasePolicy{}, brokenKv{})
	if h, err := down.History("L1"); err == nil || h != nil {
		t.Errorf("History over a broken store: %v %v", h, err)
	}
	if r, err := down.ShardRevocations(0); err == nil || r != nil {
		t.Errorf("ShardRevocations over a broken store: %v %v", r, err)
	}
}

func TestP4xLeaseGetHistoryFailureIs500(t *testing.T) {
	reg, kv, _ := p4xLeaseSetup(t)
	h := LeaseResourceHandler(reg, LeaseHTTPOptions{Authenticate: grantsAuthWho})
	get := func() GrantsHTTPResponse {
		return h(&GrantsHTTPRequest{Method: "GET", Path: "/pca/leases/L1", Who: glkAdmin()})
	}
	if r := get(); r.Status != 200 {
		t.Fatalf("precondition: %d %v", r.Status, r.Body)
	}
	// the lease read succeeds, the ledger read after it does not
	kv.armed, kv.allow, kv.got = true, 1, 0
	r := get()
	if b, _ := r.Body.(map[string]any); r.Status != 500 || b["error"] != "server_error" {
		t.Fatalf("%d %v", r.Status, r.Body)
	}
}

func TestP4xLeaseCheckRouteShape(t *testing.T) {
	reg, _, kp := p4xLeaseSetup(t)
	h := LeaseResourceHandler(reg, LeaseHTTPOptions{Authenticate: grantsAuthWho, Now: func() int64 { return 150 }})
	body := map[string]any{"lease": glkRec(t, kp, nil)}
	r := glkPost(h, "/pca/leases/L1/check", body)
	b, _ := r.Body.(map[string]any)
	if r.Status != 200 || b["decision"] != "allow" {
		t.Fatalf("precondition: %d %v", r.Status, r.Body)
	}
	if b["lease_id"] != "L1" || fmt.Sprint(b["expires_at"]) != "200" {
		t.Errorf("an allowed check names the lease and its expiry: %v", b)
	}
	for name, req := range map[string]*GrantsHTTPRequest{
		"POST on the lease itself":  {Method: "POST", Path: "/pca/leases/L1", Body: body, Who: glkAdmin()},
		"POST on another subroute":  {Method: "POST", Path: "/pca/leases/L1/other", Body: body, Who: glkAdmin()},
		"GET on the check subroute": {Method: "GET", Path: "/pca/leases/L1/check", Who: glkAdmin()},
	} {
		if r := h(req); r.Status != 404 {
			t.Errorf("%s: %d %v", name, r.Status, r.Body)
		}
	}
}

type p4xFreshFail struct{ err error }

func (f p4xFreshFail) Advance(map[string]any, any) (map[string]any, error) { return nil, f.err }

func p4xBlueprintReg(t *testing.T, kp *KeyPair) *BlueprintRegistry {
	t.Helper()
	rec, err := SignBlueprint(kp, map[string]any{"id": "bp1", "key": "K", "ceiling": []any{}, "epoch": jnum(1), "status": "active", "issued_at": jnum(1)})
	if err != nil {
		t.Fatal(err)
	}
	reg := NewBlueprintRegistry([]string{kp.Public}, MemoryBlueprintKv())
	if code, _ := reg.Accept(rec); code != "" {
		t.Fatalf("precondition: accept %q", code)
	}
	return reg
}

func TestP4xGroupKillReturnsRevokerAndFreshAtErrors(t *testing.T) {
	kp := grantsKP("p4x-op")
	boom := errors.New("down")
	var seen map[string]any
	ok, err := GroupKill(kp, p4xBlueprintReg(t, kp), "K", GroupKillOptions{Now: jnum(5), Revoke: func(in map[string]any) error { seen = in; return nil }})
	if err != nil || ok["ok"] != true || seen["value"] != "K" {
		t.Fatalf("precondition: %v %v %v", ok, err, seen)
	}
	r, err := GroupKill(kp, p4xBlueprintReg(t, kp), "K", GroupKillOptions{Now: jnum(5), Revoke: func(map[string]any) error { return boom }})
	if err != boom || r != nil {
		t.Errorf("a failing revoker: %v %v", r, err)
	}
	r, err = GroupKill(kp, p4xBlueprintReg(t, kp), "K", GroupKillOptions{Now: jnum(5), FreshAt: p4xFreshFail{boom}})
	if err != boom || r != nil {
		t.Errorf("a failing freshness advance: %v %v", r, err)
	}
}

func TestP4xAdmitBlueprintInstance(t *testing.T) {
	pin := map[string]any{"model_id": "m"}
	bp := map[string]any{"runtime_pins": []any{pin}}
	called := 0
	verify := func(map[string]any) (any, error) {
		called++
		return map[string]any{"ok": true, "bound": true, "measured": map[string]any{"model_id": "m", "extra": "x"}}, nil
	}
	r := AdmitBlueprintInstance(bp, "doc", verify, jnum(1), nil, nil)
	if r["admitted"] != true || !reflect.DeepEqual(r["pin"], pin) || called != 1 {
		t.Fatalf("a matching measurement is admitted: %v calls=%d", r, called)
	}
	if r := AdmitBlueprintInstance(bp, nil, verify, jnum(1), nil, nil); !reflect.DeepEqual(r, map[string]any{"admitted": false, "code": "not_ok", "reason": "no evidence"}) || called != 1 {
		t.Errorf("no evidence: %v calls=%d", r, called)
	}
	if r := AdmitBlueprintInstance(map[string]any{}, nil, verify, jnum(1), nil, nil); !reflect.DeepEqual(r, map[string]any{"admitted": false, "code": "no_pins"}) {
		t.Errorf("no pins: %v", r)
	}
	failing := func(map[string]any) (any, error) { return nil, m4xNamedErr{} }
	r = AdmitBlueprintInstance(bp, "doc", failing, jnum(1), nil, nil)
	if r["admitted"] != false || r["code"] != "verifier_error" || r["reason"] != "TypeError" {
		t.Errorf("a failing verifier is a denial that names the error: %v", r)
	}
}
