package pca

import (
	"errors"
	"testing"
)

type n3yGetErrKV struct{ *MemoryAtomicKV }

var n3yGetErr = errors.New("get failed")

func (n3yGetErrKV) Get(string) ([]byte, bool, error) { return nil, false, n3yGetErr }

func TestN3yKvStateStoreGetErrorsSurface(t *testing.T) {
	s, _ := NewKvStateStore(n3yGetErrKV{NewMemoryAtomicKV()}, "", ScopeProcess)
	if l, err := s.Last("k"); l != nil || err != n3yGetErr {
		t.Fatalf("last %v %v", l, err)
	}
	if b, err := s.Budget("k"); b != nil || err != n3yGetErr {
		t.Fatalf("budget %v %v", b, err)
	}
	if p, err := s.Pin("k"); p != nil || err != n3yGetErr {
		t.Fatalf("pin %v %v", p, err)
	}
}

func TestN3yKvStateStoreCorruptBudgetAndClaimBudgeted(t *testing.T) {
	kv := NewMemoryAtomicKV()
	s, _ := NewKvStateStore(kv, "", ScopeProcess)
	l6Corrupt(t, kv, DefaultKvStatePrefix+"k")
	if b, err := s.Budget("k"); b != nil || err == nil {
		t.Fatalf("budget %v %v", b, err)
	}
	if _, res, err := s.ClaimBudgeted("k", 1, nil, nil); err != errStoreState || res.OK {
		t.Fatalf("claimBudgeted %v %v", res, err)
	}
}

func TestN3yKvStateStoreRaisePin(t *testing.T) {
	kv := NewMemoryAtomicKV()
	s, _ := NewKvStateStore(kv, "", ScopeProcess)
	if err := s.RaisePin("p", 5); err != nil {
		t.Fatalf("a first raise: %v", err)
	}
	if err := s.RaisePin("p", 7); err != nil {
		t.Fatalf("a higher raise: %v", err)
	}
	// a pin stored in another number form is left byte-for-byte when the value does not rise
	key := DefaultKvStatePrefix + "pin:q"
	if err := kv.Update(key, func([]byte) []byte { return []byte("5.0") }); err != nil {
		t.Fatal(err)
	}
	if err := s.RaisePin("q", 5); err != nil {
		t.Fatal(err)
	}
	if b, _, _ := kv.Get(key); string(b) != "5.0" {
		t.Fatalf("an equal pin is not rewritten: %q", b)
	}
	l6Corrupt(t, kv, DefaultKvStatePrefix+"pin:c")
	if err := s.RaisePin("c", 5); err != errStoreState {
		t.Fatalf("a corrupt pin fails closed: %v", err)
	}
}

func TestN3yKvStateStoreConsumeOnceNeverShortens(t *testing.T) {
	kv := NewMemoryAtomicKV()
	s, _ := NewKvStateStore(kv, "", ScopeProcess)
	key := DefaultKvStatePrefix + "once:u"
	if ok, err := s.ConsumeOnce("u", 100, 50); !ok || err != nil {
		t.Fatalf("first: %v %v", ok, err)
	}
	if ok, _ := s.ConsumeOnce("u", 60, 50); ok {
		t.Fatal("a live record is not a first use")
	}
	if b, _, _ := kv.Get(key); string(b) != "100" {
		t.Fatalf("a live record is never shortened: %q", b)
	}
	if ok, _ := s.ConsumeOnce("u", 200, 50); ok {
		t.Fatal("a live record is not a first use")
	}
	if b, _, _ := kv.Get(key); string(b) != "200" {
		t.Fatalf("a live record is extended: %q", b)
	}
	if err := kv.Update(key, func([]byte) []byte { return []byte(" 200") }); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.ConsumeOnce("u", 200, 50); ok {
		t.Fatal("a live record is not a first use")
	}
	if b, _, _ := kv.Get(key); string(b) != " 200" {
		t.Fatalf("an equal retention is not rewritten: %q", b)
	}
}
