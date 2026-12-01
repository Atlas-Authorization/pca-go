package pca

import "testing"

func TestK1xKvStateStoreLastFailsClosedOnACorruptRecord(t *testing.T) {
	kv := NewMemoryAtomicKV()
	s, _ := NewKvStateStore(kv, "", ScopeProcess)
	l6Corrupt(t, kv, DefaultKvStatePrefix+"k")
	if l, err := s.Last("k"); l != nil || err != errStoreState {
		t.Fatalf("last %v %v", l, err)
	}
}

func TestK1xKvStateStoreClaimBudgetedErrorCarriesZeroClaim(t *testing.T) {
	kv := NewMemoryAtomicKV()
	s, _ := NewKvStateStore(kv, "", ScopeProcess)
	l6Corrupt(t, kv, DefaultKvStatePrefix+"k")
	claim, res, err := s.ClaimBudgeted("k", 1, nil, nil)
	if err != errStoreState || claim != 0 || res.OK || res.LastCounter != nil {
		t.Fatalf("got %v %v %v", claim, res, err)
	}
}
