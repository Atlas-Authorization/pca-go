package pca

import "testing"

type n5xCreate struct {
	id string
	r  FrostNonceRecord
}

// n5xRecStore records every Create call it receives and delegates to the memory store.
type n5xRecStore struct {
	*MemoryFrostNonceStore
	creates []n5xCreate
}

func (s *n5xRecStore) Create(id string, r FrostNonceRecord) error {
	s.creates = append(s.creates, n5xCreate{id, r.clone()})
	return s.MemoryFrostNonceStore.Create(id, r)
}

// The contract drives the store with records of 32-byte values: hiding n, binding n+1, commitments n+2 and n+3, created at n.
func TestN5xNonceContractRecordShape(t *testing.T) {
	var rs *n5xRecStore
	err := AssertFrostNonceStoreContract(func() FrostNonceStore {
		rs = &n5xRecStore{MemoryFrostNonceStore: NewMemoryFrostNonceStore()}
		return rs
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]byte{"a": 1, "b": 5}
	seen := map[string]bool{}
	for _, c := range rs.creates {
		n, ok := want[c.id]
		if !ok || seen[c.id] {
			continue // the later calls are refused re-creates
		}
		seen[c.id] = true
		for i, part := range [][]byte{c.r.Hiding, c.r.Binding, c.r.HidingCommitment, c.r.BindingCommitment} {
			if len(part) != 32 {
				t.Fatalf("%s part %d is %d bytes", c.id, i, len(part))
			}
			for _, b := range part {
				if b != n+byte(i) {
					t.Fatalf("%s part %d holds %d, want %d", c.id, i, b, n+byte(i))
				}
			}
		}
		if c.r.CreatedAt != float64(n) {
			t.Fatalf("%s created at %v", c.id, c.r.CreatedAt)
		}
	}
	if !seen["a"] || !seen["b"] {
		t.Fatalf("the contract must create a and b: %v", seen)
	}
}

func TestN5xNonceDropZeroisesBothSecrets(t *testing.T) {
	s := NewMemoryFrostNonceStore()
	rec := FrostNonceRecord{Hiding: []byte{1, 2, 3}, Binding: []byte{4, 5, 6}, HidingCommitment: []byte{7}, BindingCommitment: []byte{8}, CreatedAt: 1}
	if err := s.Create("a", rec); err != nil {
		t.Fatal(err)
	}
	held := s.live["a"]
	if err := s.Drop("a"); err != nil {
		t.Fatal(err)
	}
	for i := range held.Hiding {
		if held.Hiding[i] != 0 || held.Binding[i] != 0 {
			t.Fatalf("drop must zeroise the nonce secrets: %v %v", held.Hiding, held.Binding)
		}
	}
}
