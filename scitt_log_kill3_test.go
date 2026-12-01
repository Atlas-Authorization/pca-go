package pca

import (
	"bytes"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
)

// k5xRaceErrStore fails every append of a racing entry (the store-contract check races entries 11..14).
type k5xRaceErrStore struct{ *ScittMemoryLogStore }

func (s *k5xRaceErrStore) Append(n int64, e []byte, nodes []ScittStoredNode) (bool, error) {
	if n == 1 && len(e) == 1 && e[0] >= 11 {
		return false, errors.New("boom")
	}
	return s.ScittMemoryLogStore.Append(n, e, nodes)
}

func TestK5xCheckLogStoreReportsAnErrorFromTheRace(t *testing.T) {
	st := &k5xRaceErrStore{NewScittMemoryLogStore()}
	got := ScittCheckLogStore(func() (ScittLogStore, error) { return st, nil })
	if want := []string{"the store threw: boom"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

// A subtree range aligned to its own size is read from the stored node, not recomputed from the leaves.
func TestK5xReaderUsesAStoredAlignedSubtree(t *testing.T) {
	st := NewScittMemoryLogStore()
	d := l12Dur(t, st, 6)
	root4, err := d.reader.rng(0, 4)
	if err != nil {
		t.Fatal(err)
	}
	marker := bytes.Repeat([]byte{0x5a}, 32)
	st.mu.Lock()
	st.nodes[[2]int64{1, 2}] = marker
	st.mu.Unlock()
	got, err := d.reader.root(6)
	if err != nil {
		t.Fatal(err)
	}
	if want := ScittNodeHash(root4, marker); !bytes.Equal(got, want) {
		t.Fatalf("root %x want %x", got, want)
	}
}

func TestK5xFileStoreRefusesMoreThan65535Nodes(t *testing.T) {
	s, err := OpenScittFileLogStore(filepath.Join(t.TempDir(), "n.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	nodes := make([]ScittStoredNode, 65536)
	h := make([]byte, 32)
	for i := range nodes {
		nodes[i] = ScittStoredNode{Level: 0, Index: int64(i), Hash: h}
	}
	ok, err := s.Append(0, []byte{1}, nodes)
	if ce, isCoded := err.(*CodedError); ok || !isCoded || ce.Code != ScittErrStoreCorrupt {
		t.Fatalf("got %v %v", ok, err)
	}
	if size, _ := s.Size(); size != 0 {
		t.Fatalf("size %d", size)
	}
}

// The smallest valid record (an empty entry and no nodes, 6 payload bytes) loads back.
func TestK5xFileStoreReloadsTheSmallestRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "min.log")
	s, err := OpenScittFileLogStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Append(0, []byte{}, nil); !ok || err != nil {
		t.Fatalf("append: %v %v", ok, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := OpenScittFileLogStore(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	if size, err := s2.Size(); err != nil || size != 1 {
		t.Fatalf("size %d %v", size, err)
	}
}
