package pca

import "testing"

// l6EmptyMissKV reports a miss together with a non-nil empty value, as a backend that returns a zero-length buffer would.
type l6EmptyMissKV struct{ *MemoryAtomicKV }

func (l6EmptyMissKV) Get(string) ([]byte, bool, error) { return []byte{}, false, nil }

// l6RetryKV runs the update function twice, the second time on the first result, like an optimistic kv that lost a race.
type l6RetryKV struct{ *MemoryAtomicKV }

func (r l6RetryKV) Update(key string, fn func(prev []byte) []byte) error {
	return r.MemoryAtomicKV.Update(key, func(prev []byte) []byte {
		first := fn(prev)
		if first == nil {
			return nil
		}
		return fn(first)
	})
}

func l6Corrupt(t *testing.T, kv AtomicKV, key string) {
	t.Helper()
	if err := kv.Update(key, func([]byte) []byte { return []byte("{") }); err != nil {
		t.Fatal(err)
	}
}

func TestL6KvStateStorePrefixAndScopeDefaults(t *testing.T) {
	kv := NewMemoryAtomicKV()
	s, err := NewKvStateStore(kv, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if s.Scope() != ScopeShared {
		t.Fatalf("scope %q", s.Scope())
	}
	if r, _ := s.Claim("k", 1); !r.OK {
		t.Fatal("claim")
	}
	if _, ok, _ := kv.Get(DefaultKvStatePrefix + "k"); !ok {
		t.Fatal("default prefix not used")
	}
	kv2 := NewMemoryAtomicKV()
	s2, _ := NewKvStateStore(kv2, "mine:", ScopeProcess)
	if s2.Scope() != ScopeProcess {
		t.Fatalf("scope %q", s2.Scope())
	}
	if r, _ := s2.Claim("k", 1); !r.OK {
		t.Fatal("claim")
	}
	if _, ok, _ := kv2.Get("mine:k"); !ok {
		t.Fatal("custom prefix not used")
	}
	if _, ok, _ := kv2.Get(DefaultKvStatePrefix + "k"); ok {
		t.Fatal("default prefix used instead of the custom one")
	}
	if _, err := NewKvStateStore(nil, "", ""); err == nil {
		t.Fatal("nil kv")
	}
}

func TestL6KvStateStoreCorruptRecordsFailClosed(t *testing.T) {
	kv := NewMemoryAtomicKV()
	s, _ := NewKvStateStore(kv, "", ScopeProcess)
	l6Corrupt(t, kv, DefaultKvStatePrefix+"k")
	if _, err := s.Claim("k", 1); err != errStoreState {
		t.Fatalf("claim err %v", err)
	}
	l6Corrupt(t, kv, DefaultKvStatePrefix+"pin:p")
	if v, err := s.Pin("p"); err == nil || v != nil {
		t.Fatalf("pin %v %v", v, err)
	}
	l6Corrupt(t, kv, DefaultKvStatePrefix+"once:u")
	if ok, err := s.ConsumeOnce("u", 100, 50); ok || err != errStoreState {
		t.Fatalf("once %v %v", ok, err)
	}
}

func TestL6KvStateStoreLastTreatsAMissAsNone(t *testing.T) {
	s, _ := NewKvStateStore(l6EmptyMissKV{NewMemoryAtomicKV()}, "", ScopeProcess)
	if l, err := s.Last("k"); l != nil || err != nil {
		t.Fatalf("last %v %v", l, err)
	}
}

func TestL6KvStateStoreConsumeOnceRefusalIsNotAFirstUse(t *testing.T) {
	s, _ := NewKvStateStore(NewMemoryAtomicKV(), "", ScopeProcess)
	if ok, err := s.ConsumeOnce("", 100, 50); ok || err != ErrConsumeOnce {
		t.Fatalf("%v %v", ok, err)
	}
	if ok, err := s.ConsumeOnce("x", 10, 50); ok || err != ErrConsumeOnce {
		t.Fatalf("%v %v", ok, err)
	}
	if ok, err := s.ConsumeOnce("x", 50, 50); !ok || err != nil {
		t.Fatalf("a record that expires exactly now is still accepted: %v %v", ok, err)
	}
}

func TestL6KvStateStoreConsumeOnceRetryResetsFirst(t *testing.T) {
	s, _ := NewKvStateStore(l6RetryKV{NewMemoryAtomicKV()}, "", ScopeProcess)
	if ok, err := s.ConsumeOnce("u", 100, 50); ok || err != nil {
		t.Fatalf("a retry that sees a live record is not a first use: %v %v", ok, err)
	}
}
