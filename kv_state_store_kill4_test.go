package pca

import "testing"

// A refused claim leaves the stored record byte-for-byte as it was.
func TestP8xKvStateStoreRefusedClaimsDoNotRewrite(t *testing.T) {
	kv := NewMemoryAtomicKV()
	s, _ := NewKvStateStore(kv, "", ScopeProcess)
	key := DefaultKvStatePrefix + "k"
	raw := `{"lastCounter": 5}`
	if err := kv.Update(key, func([]byte) []byte { return []byte(raw) }); err != nil {
		t.Fatal(err)
	}
	if r, err := s.Claim("k", 3); err != nil || r.OK || r.LastCounter == nil || *r.LastCounter != 5 {
		t.Fatalf("claim: %v %v", r, err)
	}
	if b, _, _ := kv.Get(key); string(b) != raw {
		t.Fatalf("a replayed claim must not rewrite the record: %q", b)
	}
	if claim, r, err := s.ClaimBudgeted("k", 5, nil, nil); err != nil || claim != BudgetReplay || r.OK {
		t.Fatalf("budgeted claim: %v %v %v", claim, r, err)
	}
	if b, _, _ := kv.Get(key); string(b) != raw {
		t.Fatalf("a replayed budgeted claim must not rewrite the record: %q", b)
	}
}

// The pin takes a higher value and keeps it against a lower one.
func TestP8xKvStateStorePinRises(t *testing.T) {
	s, _ := NewKvStateStore(NewMemoryAtomicKV(), "", ScopeProcess)
	for _, v := range []float64{5, 7, 3} {
		if err := s.RaisePin("p", v); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.Pin("p"); err != nil || got == nil || *got != 7 {
		t.Fatalf("pin %v %v", got, err)
	}
}

// A record that is retained until exactly now is still live.
func TestP8xKvStateStoreConsumeOnceRecordExpiringNowIsLive(t *testing.T) {
	s, _ := NewKvStateStore(NewMemoryAtomicKV(), "", ScopeProcess)
	if ok, err := s.ConsumeOnce("u", 100, 50); !ok || err != nil {
		t.Fatalf("first: %v %v", ok, err)
	}
	if ok, err := s.ConsumeOnce("u", 150, 100); ok || err != nil {
		t.Fatalf("a record retained until now is live: %v %v", ok, err)
	}
}
