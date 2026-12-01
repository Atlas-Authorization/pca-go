package pca

import "testing"

func TestFrostNonceStoreSpendZeroisesSecrets(t *testing.T) {
	s := NewMemoryFrostNonceStore()
	rec := FrostNonceRecord{Hiding: []byte{1, 2, 3}, Binding: []byte{4, 5, 6}, HidingCommitment: []byte{7}, BindingCommitment: []byte{8}, CreatedAt: 1}
	if err := s.Create("a", rec); err != nil {
		t.Fatal(err)
	}
	held := s.live["a"] // the store's own secret buffers
	if err := s.Spend("a"); err != nil {
		t.Fatal(err)
	}
	for i := range held.Hiding {
		if held.Hiding[i] != 0 || held.Binding[i] != 0 {
			t.Fatalf("spend must zeroise the nonce secrets: %v %v", held.Hiding, held.Binding)
		}
	}
}
