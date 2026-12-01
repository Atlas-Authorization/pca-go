package pca

import "testing"

func TestP3xFrostNonceStoreDropZeroisesSecrets(t *testing.T) {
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

// p3xFrostProbe records what the contract feeds the store and whether it drops an id that never existed.
type p3xFrostProbe struct {
	*MemoryFrostNonceStore
	created      map[string]FrostNonceRecord
	droppedGhost bool
}

func (p *p3xFrostProbe) Create(id string, r FrostNonceRecord) error {
	if _, ok := p.created[id]; !ok {
		p.created[id] = r
	}
	return p.MemoryFrostNonceStore.Create(id, r)
}

func (p *p3xFrostProbe) Drop(id string) error {
	if id == "never-existed" {
		p.droppedGhost = true
	}
	return p.MemoryFrostNonceStore.Drop(id)
}

func TestP3xFrostNonceContractRecordsAndGhostDrop(t *testing.T) {
	p := &p3xFrostProbe{MemoryFrostNonceStore: NewMemoryFrostNonceStore(), created: map[string]FrostNonceRecord{}}
	if err := AssertFrostNonceStoreContract(func() FrostNonceStore { return p }, nil); err != nil {
		t.Fatal(err)
	}
	if !p.droppedGhost {
		t.Fatal("the contract must drop an id that never existed")
	}
	r := p.created["a"]
	for name, c := range map[string][2]byte{
		"hiding": {r.Hiding[0], 1}, "binding": {r.Binding[0], 2},
		"hiding commitment": {r.HidingCommitment[0], 3}, "binding commitment": {r.BindingCommitment[0], 4},
	} {
		if c[0] != c[1] {
			t.Errorf("%s byte = %d, want %d", name, c[0], c[1])
		}
	}
	if len(r.Hiding) != 32 || r.CreatedAt != 1 {
		t.Fatalf("%d %v", len(r.Hiding), r.CreatedAt)
	}
}
